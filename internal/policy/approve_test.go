package policy

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// fakeRun returns a Run func that records the call and answers with out/err.
type fakeRun struct {
	out  []byte
	err  error
	name string
	args []string
	env  []string
	hits int
}

func (f *fakeRun) run(ctx context.Context, name string, args, env []string) ([]byte, error) {
	f.hits++
	f.name, f.args, f.env = name, args, env
	return f.out, f.err
}

func exitErr(t *testing.T) error {
	t.Helper()
	err := exec.Command("sh", "-c", "exit 1").Run()
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("expected ExitError, got %v", err)
	}
	return err
}

func found(string) (string, error) { return "/usr/bin/x", nil }
func missing(string) (string, error) {
	return "", exec.ErrNotFound
}

var testPrompt = Prompt{
	Tool:    "shell",
	Rule:    "ask-destructive-shell",
	Reason:  "destructive shell command",
	Preview: "rm -rf ./build",
	Timeout: 30 * time.Second,
}

func TestNativeApproveSimulatedAnswers(t *testing.T) {
	tests := []struct {
		name   string
		goos   string
		out    string
		runErr bool
		want   bool
	}{
		{"macOS approve", "darwin", "button returned:Approve\n", false, true},
		{"macOS deny button", "darwin", "button returned:Deny\n", false, false},
		{"macOS gave up (timeout) is deny", "darwin", "button returned:Deny, gave up:true\n", false, false},
		{"macOS escape/close is deny", "darwin", "", true, false},
		{"linux zenity OK is approve", "linux", "", false, true},
		{"linux zenity cancel is deny", "linux", "", true, false},
		{"windows Yes is approve", "windows", "", false, true},
		{"windows No is deny", "windows", "", true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeRun{out: []byte(tt.out)}
			if tt.runErr {
				f.err = exitErr(t)
			}
			a := NativeApprover{
				GOOS:     tt.goos,
				LookPath: found,
				Getenv:   func(string) string { return ":0" },
				Run:      f.run,
			}
			ok, err := a.Approve(context.Background(), testPrompt)
			if err != nil {
				t.Fatalf("Approve error: %v", err)
			}
			if ok != tt.want {
				t.Errorf("approved = %v, want %v", ok, tt.want)
			}
		})
	}
}

func TestNativeApproveLaunchFailureIsError(t *testing.T) {
	f := &fakeRun{err: errors.New("exec: no such file")}
	a := NativeApprover{GOOS: "darwin", LookPath: found, Run: f.run}
	ok, err := a.Approve(context.Background(), testPrompt)
	if ok || err == nil {
		t.Errorf("ok=%v err=%v, want denial with error", ok, err)
	}
}

func TestNativeApproveTimeoutDenies(t *testing.T) {
	// A dialog that never answers: the run blocks until the context ends.
	blocking := func(ctx context.Context, name string, args, env []string) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	a := NativeApprover{GOOS: "darwin", LookPath: found, Run: blocking}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	ok, err := a.Approve(ctx, testPrompt)
	if ok {
		t.Fatal("timed-out dialog was approved")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want deadline exceeded", err)
	}
}

func TestMacCommandPassesTextAsArgumentsNotScript(t *testing.T) {
	hostile := Prompt{Tool: `evil" & do shell script "rm -rf ~`, Rule: "r", Preview: `"; tell app "Finder" to quit`, Timeout: 10 * time.Second}
	f := &fakeRun{out: []byte("button returned:Approve")}
	a := NativeApprover{GOOS: "darwin", LookPath: found, Run: f.run}
	if _, err := a.Approve(context.Background(), hostile); err != nil {
		t.Fatal(err)
	}
	if f.name != "osascript" {
		t.Fatalf("name = %s", f.name)
	}
	script := strings.Join(f.args, "\n")
	for _, bad := range []string{"do shell script", "tell app", "rm -rf ~"} {
		// The hostile text must appear only as a single argv element, never
		// in an -e script line.
		for i := 0; i < len(f.args); i++ {
			if f.args[i] == "-e" && strings.Contains(f.args[i+1], bad) {
				t.Errorf("user text %q leaked into script: %s", bad, f.args[i+1])
			}
		}
	}
	found := false
	for _, a := range f.args {
		if strings.Contains(a, "do shell script") {
			found = true
		}
	}
	if !found {
		t.Error("message was not passed as an argument")
	}
	if !strings.Contains(script, "giving up after (item 3 of argv as integer)") {
		t.Error("timeout not enforced by the dialog itself")
	}
	if got := f.args[len(f.args)-1]; got != "10" {
		t.Errorf("timeout argument = %q, want 10", got)
	}
}

func TestLinuxPrefersZenityThenKdialog(t *testing.T) {
	onlyKdialog := func(name string) (string, error) {
		if name == "kdialog" {
			return "/usr/bin/kdialog", nil
		}
		return "", exec.ErrNotFound
	}
	f := &fakeRun{}
	a := NativeApprover{GOOS: "linux", LookPath: onlyKdialog, Getenv: func(k string) string {
		if k == "WAYLAND_DISPLAY" {
			return "wayland-0"
		}
		return ""
	}, Run: f.run}
	if _, err := a.Approve(context.Background(), testPrompt); err != nil {
		t.Fatal(err)
	}
	if f.name != "kdialog" {
		t.Errorf("name = %s, want kdialog", f.name)
	}

	f = &fakeRun{}
	a.LookPath = found
	a.Run = f.run
	if _, err := a.Approve(context.Background(), testPrompt); err != nil {
		t.Fatal(err)
	}
	if f.name != "zenity" {
		t.Errorf("name = %s, want zenity", f.name)
	}
	if !contains(f.args, "--timeout=30") {
		t.Errorf("zenity args missing timeout: %v", f.args)
	}
}

func TestLinuxWithoutDisplayOrDialogDenies(t *testing.T) {
	noDisplay := NativeApprover{GOOS: "linux", LookPath: found, Getenv: func(string) string { return "" }, Run: (&fakeRun{}).run}
	if ok, err := noDisplay.Approve(context.Background(), testPrompt); ok || err == nil {
		t.Errorf("no display: ok=%v err=%v, want denial with error", ok, err)
	}

	noTool := NativeApprover{GOOS: "linux", LookPath: missing, Getenv: func(string) string { return ":0" }, Run: (&fakeRun{}).run}
	if ok, err := noTool.Approve(context.Background(), testPrompt); ok || err == nil {
		t.Errorf("no dialog tool: ok=%v err=%v, want denial with error", ok, err)
	}
}

func TestWindowsPassesTextThroughEnvironment(t *testing.T) {
	f := &fakeRun{}
	a := NativeApprover{GOOS: "windows", LookPath: found, Run: f.run}
	hostile := testPrompt
	hostile.Preview = `"); Remove-Item C:\ -Recurse; ("`
	if _, err := a.Approve(context.Background(), hostile); err != nil {
		t.Fatal(err)
	}
	if f.name != "powershell" {
		t.Fatalf("name = %s", f.name)
	}
	if contains(f.args, hostile.Preview) {
		t.Error("user text was placed in the PowerShell script")
	}
	if !anyPrefix(f.env, "MCPG_MESSAGE=") {
		t.Error("message not passed in MCPG_MESSAGE")
	}
}

func TestUnsupportedOSDenies(t *testing.T) {
	a := NativeApprover{GOOS: "plan9", LookPath: found, Run: (&fakeRun{}).run}
	if ok, err := a.Approve(context.Background(), testPrompt); ok || err == nil {
		t.Errorf("ok=%v err=%v, want denial with error", ok, err)
	}
}

func TestTimeoutSecondsRoundsUp(t *testing.T) {
	cases := map[time.Duration]int{
		0:                       1,
		500 * time.Millisecond:  1,
		1500 * time.Millisecond: 2,
		30 * time.Second:        30,
	}
	for d, want := range cases {
		if got := timeoutSeconds(d); got != want {
			t.Errorf("timeoutSeconds(%v) = %d, want %d", d, got, want)
		}
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func anyPrefix(list []string, p string) bool {
	for _, v := range list {
		if strings.HasPrefix(v, p) {
			return true
		}
	}
	return false
}
