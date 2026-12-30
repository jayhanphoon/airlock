package policy

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Prompt is what the user is asked to approve.
type Prompt struct {
	ID      string
	Server  string
	Tool    string
	Rule    string
	Reason  string
	Preview string
	Timeout time.Duration
}

// Approver asks a human. It returns true only for an explicit approval. A
// timeout, a cancellation, or a failure to show the dialog is a denial, with an
// error for failures.
type Approver interface {
	Approve(ctx context.Context, p Prompt) (bool, error)
}

// NativeApprover shows an OS dialog using a tool that ships with the platform:
// osascript on macOS, zenity or kdialog on Linux, and PowerShell MessageBox on
// Windows. It adds no Go dependencies. The zero value is ready to use.
type NativeApprover struct {
	// GOOS selects the dialog. Empty means runtime.GOOS.
	GOOS string
	// Getenv reads the environment (used for the Linux display check). Nil means os.Getenv.
	Getenv func(string) string
	// LookPath finds a tool on PATH. Nil means exec.LookPath.
	LookPath func(string) (string, error)
	// Run executes a dialog and returns its stdout. Nil means runCommand.
	Run func(ctx context.Context, name string, args, env []string) ([]byte, error)
}

// dialog is one ready-to-run dialog invocation.
type dialog struct {
	name string
	args []string
	env  []string
	// approved reports whether the finished run means "approve". It is only
	// consulted when the run exited without an error.
	approved func(out []byte) bool
}

// Approve shows the dialog and waits for an answer or for ctx to end.
func (a NativeApprover) Approve(ctx context.Context, p Prompt) (bool, error) {
	d, err := a.dialogFor(p)
	if err != nil {
		return false, err
	}
	run := a.Run
	if run == nil {
		run = runCommand
	}
	out, runErr := run(ctx, d.name, d.args, d.env)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, ctxErr
	}
	if runErr != nil {
		// Non-zero exit means the user denied or closed the dialog. Only a
		// failure to start the program is a real error.
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			return false, nil
		}
		return false, runErr
	}
	return d.approved(out), nil
}

func (a NativeApprover) dialogFor(p Prompt) (dialog, error) {
	goos := a.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	lookPath := a.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	getenv := a.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}

	title := "airlock: approve tool call"
	msg := buildMessage(p)
	secs := timeoutSeconds(p.Timeout)

	switch goos {
	case "darwin":
		if _, err := lookPath("osascript"); err != nil {
			return dialog{}, fmt.Errorf("osascript not found: %w", err)
		}
		// Message, title and timeout are passed as argv, never spliced into the
		// script, so their text cannot change the script.
		return dialog{
			name: "osascript",
			args: []string{
				"-e", "on run argv",
				"-e", `display dialog (item 1 of argv) with title (item 2 of argv) buttons {"Deny", "Approve"} default button "Deny" with icon caution giving up after (item 3 of argv as integer)`,
				"-e", "end run",
				msg, title, strconv.Itoa(secs),
			},
			approved: func(out []byte) bool {
				s := string(out)
				return strings.Contains(s, "button returned:Approve") && !strings.Contains(s, "gave up:true")
			},
		}, nil

	case "linux":
		if getenv("DISPLAY") == "" && getenv("WAYLAND_DISPLAY") == "" {
			return dialog{}, errors.New("no graphical display (DISPLAY/WAYLAND_DISPLAY unset)")
		}
		if _, err := lookPath("zenity"); err == nil {
			return dialog{
				name: "zenity",
				args: []string{
					"--question",
					"--title=" + title,
					"--text=" + escapeMarkup(msg),
					"--ok-label=Approve",
					"--cancel-label=Deny",
					"--default-cancel",
					"--timeout=" + strconv.Itoa(secs),
					"--width=480",
				},
				// zenity exits 0 for OK (Approve); Deny, close and timeout exit non-zero.
				approved: func([]byte) bool { return true },
			}, nil
		}
		if _, err := lookPath("kdialog"); err == nil {
			return dialog{
				name: "kdialog",
				args: []string{
					"--title", title,
					"--yes-label", "Approve",
					"--no-label", "Deny",
					"--timeout", strconv.Itoa(secs),
					"--yesno", msg,
				},
				approved: func([]byte) bool { return true },
			}, nil
		}
		return dialog{}, errors.New("no dialog tool found (install zenity or kdialog)")

	case "windows":
		if _, err := lookPath("powershell"); err != nil {
			return dialog{}, fmt.Errorf("powershell not found: %w", err)
		}
		// The text goes in environment variables so quoting cannot break the script.
		// Yes = Approve, No = Deny. The default button is No.
		const script = `Add-Type -AssemblyName System.Windows.Forms; ` +
			`$r = [System.Windows.Forms.MessageBox]::Show($env:MCPG_MESSAGE, $env:MCPG_TITLE, 'YesNo', 'Warning', 'Button2'); ` +
			`if ($r -eq 'Yes') { exit 0 } else { exit 1 }`
		return dialog{
			name: "powershell",
			args: []string{"-NoProfile", "-NonInteractive", "-Command", script},
			env:  []string{"MCPG_TITLE=" + title, "MCPG_MESSAGE=" + msg},
			// Exit 0 means Yes (Approve).
			approved: func([]byte) bool { return true },
		}, nil
	}
	return dialog{}, fmt.Errorf("no approval dialog for %s", goos)
}

// buildMessage is the text shown in the dialog. It names the tool, rule and
// matched text, and never shows anything the user did not already send.
func buildMessage(p Prompt) string {
	var b strings.Builder
	fmt.Fprintf(&b, "An AI assistant wants to call the tool %q.", p.Tool)
	if p.Rule != "" {
		fmt.Fprintf(&b, "\n\nRule: %s", p.Rule)
	}
	if p.Reason != "" {
		fmt.Fprintf(&b, "\nWhy: %s", p.Reason)
	}
	if p.Preview != "" {
		fmt.Fprintf(&b, "\n\nMatched: %s", p.Preview)
	}
	b.WriteString("\n\nApprove this call?")
	return b.String()
}

// timeoutSeconds rounds up to at least one second, since dialogs take whole seconds.
func timeoutSeconds(d time.Duration) int {
	s := int(math.Ceil(d.Seconds()))
	if s < 1 {
		s = 1
	}
	return s
}

// escapeMarkup escapes text for zenity, which parses --text as Pango markup.
func escapeMarkup(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

// runCommand runs a dialog with no stdin, so it cannot read the protocol stream.
// Its stdout is returned. Killing ctx kills the dialog.
func runCommand(ctx context.Context, name string, args, env []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	return cmd.Output()
}
