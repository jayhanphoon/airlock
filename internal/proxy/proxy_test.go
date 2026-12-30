package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/jayhanphoon/airlock/internal/dlp"
	"github.com/jayhanphoon/airlock/internal/event"
)

// helperEnv selects a fake downstream MCP server when set. The test binary
// re-executes itself with this variable, so tests need no external servers.
const helperEnv = "MCP_GUARD_TEST_HELPER"

func TestMain(m *testing.M) {
	if mode := os.Getenv(helperEnv); mode != "" {
		runHelper(mode)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// runHelper echoes every stdin line to stdout and writes noise to stderr.
// This checks that stdout carries only the protocol and stderr stays separate.
func runHelper(mode string) {
	if mode == "respond" {
		runRespondHelper()
		return
	}
	r := bufio.NewReader(os.Stdin)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			_, _ = os.Stdout.Write(line)
			fmt.Fprintf(os.Stderr, "helper-stderr: %d bytes\n", len(line))
		}
		if err != nil {
			break
		}
	}
	if mode == "exit3" {
		os.Exit(3)
	}
}

// runRespondHelper answers every request with the JSON in MCP_GUARD_TEST_PAYLOAD
// as its result. Notifications get no reply.
func runRespondHelper() {
	payload := os.Getenv("MCP_GUARD_TEST_PAYLOAD")
	r := bufio.NewReader(os.Stdin)
	for {
		line, err := r.ReadBytes('\n')
		var msg struct {
			ID json.RawMessage `json:"id"`
		}
		if len(line) > 0 && json.Unmarshal(line, &msg) == nil && len(msg.ID) > 0 {
			fmt.Fprintf(os.Stdout, `{"jsonrpc":"2.0","id":%s,"result":%s}`+"\n", msg.ID, payload)
		}
		if err != nil {
			return
		}
	}
}

type result struct {
	stdout string
	stderr string
	log    []map[string]any
}

func runWithHelper(t *testing.T, mode, input string) (result, error) {
	t.Helper()
	var stdout, stderr, logBuf bytes.Buffer
	spec := Spec{
		Command: os.Args[0],
		Env:     map[string]string{helperEnv: mode},
		Stderr:  &stderr,
	}
	err := Run(context.Background(), spec, strings.NewReader(input), &stdout, NewLogger(&logBuf))

	var entries []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		if line == "" {
			continue
		}
		var e map[string]any
		if jerr := json.Unmarshal([]byte(line), &e); jerr != nil {
			t.Fatalf("log line is not JSON: %v\n%s", jerr, line)
		}
		entries = append(entries, e)
	}
	return result{stdout: stdout.String(), stderr: stderr.String(), log: entries}, err
}

const (
	reqInit = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`
	notif   = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	reqCall = `{"jsonrpc":"2.0","id":"c-2","method":"tools/call","params":{"name":"read_file"}}`
)

func TestPassthroughIsByteExact(t *testing.T) {
	input := reqInit + "\n" + notif + "\n" + reqCall + "\n"

	res, err := runWithHelper(t, "echo", input)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.stdout != input {
		t.Errorf("stdout differs from input\n got: %q\nwant: %q", res.stdout, input)
	}
}

func TestStderrNeverReachesClientStdout(t *testing.T) {
	res, err := runWithHelper(t, "echo", reqInit+"\n"+reqCall+"\n")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(res.stderr, "helper-stderr") {
		t.Errorf("downstream stderr was not forwarded to Spec.Stderr: %q", res.stderr)
	}
	if strings.Contains(res.stdout, "helper-stderr") {
		t.Errorf("downstream stderr leaked into client stdout: %q", res.stdout)
	}
	for _, line := range strings.Split(strings.TrimSpace(res.stdout), "\n") {
		var v map[string]any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Errorf("client stdout line is not valid JSON: %q", line)
		}
	}
}

func TestNonJSONLineForwardedUnchanged(t *testing.T) {
	// Transparent proxy: invalid JSON is forwarded, not dropped or repaired.
	input := "not json at all\n" + reqInit + "\n"
	res, err := runWithHelper(t, "echo", input)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.stdout != input {
		t.Errorf("stdout = %q, want %q", res.stdout, input)
	}
	// Two messages, each logged in both directions: 4 entries in total.
	if len(res.log) != 4 {
		t.Fatalf("log entries = %d, want 4: %v", len(res.log), res.log)
	}
	invalid := 0
	for _, e := range res.log {
		if e["kind"] == "invalid" && e["dir"] == string(ClientToServer) {
			invalid++
		}
	}
	if invalid != 1 {
		t.Errorf("client->server invalid entries = %d, want 1: %v", invalid, res.log)
	}
}

func TestLargeMessageSurvivesIntact(t *testing.T) {
	// Far above bufio.Scanner's 64 KiB default; real tool results can be this big.
	big := strings.Repeat("x", 2*1024*1024)
	line := `{"jsonrpc":"2.0","id":9,"result":{"text":"` + big + `"}}` + "\n"

	res, err := runWithHelper(t, "echo", line)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.stdout != line {
		t.Errorf("large message corrupted: got %d bytes, want %d", len(res.stdout), len(line))
	}
}

func TestFinalLineWithoutNewlineIsForwarded(t *testing.T) {
	res, err := runWithHelper(t, "echo", reqInit)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.stdout != reqInit {
		t.Errorf("stdout = %q, want %q", res.stdout, reqInit)
	}
}

func TestLogRecordsBothDirections(t *testing.T) {
	res, err := runWithHelper(t, "echo", reqInit+"\n"+notif+"\n")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	// Each message is seen once client->server and once server->client.
	if len(res.log) != 4 {
		t.Fatalf("log entries = %d, want 4: %v", len(res.log), res.log)
	}
	counts := map[string]int{}
	for _, e := range res.log {
		counts[fmt.Sprintf("%v/%v", e["dir"], e["kind"])]++
	}
	want := map[string]int{
		"client->server/request":      1,
		"client->server/notification": 1,
		"server->client/request":      1,
		"server->client/notification": 1,
	}
	for k, v := range want {
		if counts[k] != v {
			t.Errorf("count[%s] = %d, want %d (all: %v)", k, counts[k], v, counts)
		}
	}
}

func TestLogCarriesMethodAndID(t *testing.T) {
	res, err := runWithHelper(t, "echo", reqCall+"\n")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.log) == 0 {
		t.Fatal("no log entries")
	}
	first := res.log[0]
	if first["method"] != "tools/call" {
		t.Errorf("method = %v, want tools/call", first["method"])
	}
	if first["id"] != "c-2" {
		t.Errorf("id = %v, want c-2", first["id"])
	}
	if first["raw"] != reqCall {
		t.Errorf("raw = %v, want original line", first["raw"])
	}
}

func TestDownstreamExitStatusIsReturned(t *testing.T) {
	_, err := runWithHelper(t, "exit3", reqInit+"\n")
	if err == nil || !strings.Contains(err.Error(), "exit status 3") {
		t.Fatalf("err = %v, want exit status 3", err)
	}
}

func TestMissingCommandFails(t *testing.T) {
	var out bytes.Buffer
	err := Run(context.Background(),
		Spec{Command: "/definitely/not/a/real/binary"},
		strings.NewReader(""), &out, nil)
	if err == nil {
		t.Fatal("expected error for missing command")
	}
	if out.Len() != 0 {
		t.Errorf("no output expected, got %q", out.String())
	}
}

func TestMergeEnvOverrides(t *testing.T) {
	got := mergeEnv([]string{"A=1", "B=old"}, map[string]string{"B": "new", "C": "3"})
	seen := map[string]string{}
	for _, kv := range got {
		k, v, _ := strings.Cut(kv, "=")
		seen[k] = v
	}
	if seen["A"] != "1" || seen["B"] != "new" || seen["C"] != "3" {
		t.Errorf("mergeEnv = %v", seen)
	}
}

func TestFilterRedactsToolResultsBeforeClient(t *testing.T) {
	const secret = "sk-proj-FAKE0123456789abcdefFAKE0123456789"
	payload := `{"content":[{"type":"text","text":"OPENAI_API_KEY=` + secret + `"}]}`

	var stdout, stderr, logBuf bytes.Buffer
	scrub := dlp.New()
	spec := Spec{
		Command: os.Args[0],
		Env:     map[string]string{helperEnv: "respond", "MCP_GUARD_TEST_PAYLOAD": payload},
		Stderr:  &stderr,
		Filter:  scrub.Filter,
	}
	input := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"env"}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n" +
		`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"

	if err := Run(context.Background(), spec, strings.NewReader(input), &stdout, NewLogger(&logBuf)); err != nil {
		t.Fatalf("Run: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("client got %d lines, want 2:\n%s", len(lines), stdout.String())
	}

	// id 1 answers tools/call: must be scrubbed and still valid JSON-RPC.
	var resp struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int    `json:"id"`
		Result  struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &resp); err != nil {
		t.Fatalf("scrubbed response is not valid JSON: %v\n%s", err, lines[0])
	}
	if resp.JSONRPC != "2.0" || resp.ID != 1 {
		t.Errorf("envelope changed: %+v", resp)
	}
	if strings.Contains(lines[0], secret) {
		t.Errorf("secret reached the client: %s", lines[0])
	}
	if !strings.Contains(resp.Result.Content[0].Text, dlp.Marker) {
		t.Errorf("no redaction marker: %q", resp.Result.Content[0].Text)
	}

	// id 2 answers tools/list, which is out of scope: forwarded unchanged.
	if !strings.Contains(lines[1], secret) {
		t.Errorf("out-of-scope response was altered: %s", lines[1])
	}

	// The log holds what the client saw, so the redacted response (id 1) must
	// not contain the secret. The out-of-scope response (id 2) is logged as sent.
	for _, l := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		if strings.Contains(l, `"dir":"server->client"`) && strings.Contains(l, `"id":1,`) && strings.Contains(l, secret) {
			t.Errorf("secret written to traffic log: %s", l)
		}
	}
	if scrub.Total() == 0 {
		t.Error("scrubber reported no redactions")
	}
}

func TestGateDropsRequestAndRepliesWithoutReachingServer(t *testing.T) {
	var stdout, stderr, logBuf bytes.Buffer
	gate := func(ctx context.Context, line []byte) GateResult {
		if strings.Contains(string(line), `"tools/call"`) {
			return GateResult{
				Forward:  false,
				Reply:    []byte(`{"jsonrpc":"2.0","id":1,"result":{"isError":true}}` + "\n"),
				Decision: &event.Event{Status: event.Blocked, Outcome: "denied"},
			}
		}
		return GateResult{Forward: true}
	}
	spec := Spec{
		Command: os.Args[0],
		Env:     map[string]string{helperEnv: "echo"},
		Stderr:  &stderr,
		Gate:    gate,
	}
	input := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n"

	if err := Run(context.Background(), spec, strings.NewReader(input), &stdout, NewLogger(&logBuf)); err != nil {
		t.Fatalf("Run: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	// The echo server only sees forwarded lines, so the tools/call line can
	// appear on the client side only as the gate's reply, never as an echo.
	if len(lines) != 2 {
		t.Fatalf("client got %d lines, want 2 (reply + echo of tools/list):\n%s", len(lines), stdout.String())
	}
	if !strings.Contains(lines[0], `"isError":true`) {
		t.Errorf("first line should be the gate's reply: %s", lines[0])
	}
	if !strings.Contains(lines[1], `"method":"tools/list"`) {
		t.Errorf("second line should be the echoed tools/list: %s", lines[1])
	}
	if strings.Contains(logBuf.String(), `"dir":"client->server","kind":"request","method":"tools/call"`) {
		t.Error("dropped request was logged as forwarded")
	}
	if !strings.Contains(logBuf.String(), `"event":"policy"`) {
		t.Error("gate event was not logged")
	}
}
