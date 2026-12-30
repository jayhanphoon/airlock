package policy

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jayhanphoon/airlock/internal/proxy"
)

// scriptedApprover simulates the human. It answers each Approve call with the
// configured outcome and records the prompts it was shown.
type scriptedApprover struct {
	answer  string // "approve", "deny", "error", or "hang" (wait for the deadline)
	prompts []Prompt
}

func (s *scriptedApprover) Approve(ctx context.Context, p Prompt) (bool, error) {
	s.prompts = append(s.prompts, p)
	switch s.answer {
	case "approve":
		return true, nil
	case "deny":
		return false, nil
	case "error":
		return false, errors.New("dialog tool missing")
	case "hang":
		<-ctx.Done()
		return false, ctx.Err()
	}
	return false, nil
}

func request(id, method, params string) []byte {
	return []byte(`{"jsonrpc":"2.0","id":` + id + `,"method":"` + method + `","params":` + params + `}` + "\n")
}

func gateWith(t *testing.T, approver Approver, timeout time.Duration) proxy.Gate {
	t.Helper()
	e, err := Compile(Spec{})
	if err != nil {
		t.Fatal(err)
	}
	return NewGate(e, approver, timeout, "test", nil)
}

// replyFields decodes a tool-error reply and returns its id and text.
func replyFields(t *testing.T, reply []byte) (string, string, bool) {
	t.Helper()
	var r struct {
		ID     json.RawMessage `json:"id"`
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(reply, &r); err != nil {
		t.Fatalf("reply is not JSON: %v\n%s", err, reply)
	}
	if len(r.Result.Content) == 0 {
		t.Fatalf("reply has no content: %s", reply)
	}
	return string(r.ID), r.Result.Content[0].Text, r.Result.IsError
}

func outcomeOf(t *testing.T, res proxy.GateResult) string {
	t.Helper()
	if res.Decision == nil {
		t.Fatal("no decision recorded")
	}
	return res.Decision.Outcome
}

func TestGateAllowForwardsWithoutPrompt(t *testing.T) {
	ap := &scriptedApprover{answer: "deny"}
	gate := gateWith(t, ap, time.Second)
	res := gate(context.Background(), request("1", "tools/call", `{"name":"read_file","arguments":{"path":"a.txt"}}`))
	if !res.Forward || res.Reply != nil {
		t.Errorf("result = %+v, want forward with no reply", res)
	}
	if len(ap.prompts) != 0 {
		t.Errorf("approver consulted for an allowed call: %v", ap.prompts)
	}
	if outcomeOf(t, res) != OutcomeAllowed {
		t.Errorf("outcome = %s", outcomeOf(t, res))
	}
}

func TestGateBlockRefusesWithoutPrompt(t *testing.T) {
	e, _ := Compile(Spec{IncludeDefaults: boolp(false), Rules: []RuleSpec{
		{Name: "no-prod", Tool: "deploy", Action: "block", Reason: "production deploys are frozen"},
	}})
	ap := &scriptedApprover{answer: "approve"}
	gate := NewGate(e, ap, time.Second, "test", nil)

	res := gate(context.Background(), request(`"req-9"`, "tools/call", `{"name":"deploy","arguments":{}}`))
	if res.Forward {
		t.Fatal("blocked call was forwarded")
	}
	if len(ap.prompts) != 0 {
		t.Error("block rule must not prompt")
	}
	id, text, isErr := replyFields(t, res.Reply)
	if id != `"req-9"` || !isErr {
		t.Errorf("reply id=%s isError=%v", id, isErr)
	}
	if !strings.Contains(text, `rule "no-prod" blocks this call`) || !strings.Contains(text, "production deploys are frozen") {
		t.Errorf("reply text = %q", text)
	}
	if outcomeOf(t, res) != OutcomeBlocked {
		t.Errorf("outcome = %s", outcomeOf(t, res))
	}
}

func TestGateAskApprovedForwards(t *testing.T) {
	ap := &scriptedApprover{answer: "approve"}
	gate := gateWith(t, ap, time.Second)
	res := gate(context.Background(), request("3", "tools/call", `{"name":"shell","arguments":{"command":"sudo ls"}}`))
	if !res.Forward || len(res.Reply) != 0 {
		t.Errorf("approved call: forward=%v reply=%s", res.Forward, res.Reply)
	}
	if len(ap.prompts) != 1 {
		t.Fatalf("prompts = %d, want 1", len(ap.prompts))
	}
	p := ap.prompts[0]
	if p.Tool != "shell" || p.Rule != "ask-destructive-shell" || !strings.Contains(p.Preview, "sudo") {
		t.Errorf("prompt = %+v", p)
	}
	if p.Timeout != time.Second {
		t.Errorf("prompt timeout = %v", p.Timeout)
	}
	if outcomeOf(t, res) != OutcomeApproved {
		t.Errorf("outcome = %s", outcomeOf(t, res))
	}
}

func TestGateAskDeniedReplies(t *testing.T) {
	ap := &scriptedApprover{answer: "deny"}
	gate := gateWith(t, ap, time.Second)
	res := gate(context.Background(), request("4", "tools/call", `{"name":"sql","arguments":{"q":"DROP TABLE users"}}`))
	if res.Forward {
		t.Fatal("denied call was forwarded")
	}
	id, text, isErr := replyFields(t, res.Reply)
	if id != "4" || !isErr {
		t.Errorf("reply id=%s isError=%v", id, isErr)
	}
	if !strings.Contains(text, "denied this call") {
		t.Errorf("text = %q", text)
	}
	if outcomeOf(t, res) != OutcomeDenied {
		t.Errorf("outcome = %s", outcomeOf(t, res))
	}
}

func TestGateAskErrorDenies(t *testing.T) {
	ap := &scriptedApprover{answer: "error"}
	gate := gateWith(t, ap, time.Second)
	res := gate(context.Background(), request("5", "tools/call", `{"name":"shell","arguments":{"command":"chmod 777 x"}}`))
	if res.Forward {
		t.Fatal("call forwarded although the dialog failed")
	}
	_, text, _ := replyFields(t, res.Reply)
	if !strings.Contains(text, "approval dialog unavailable") {
		t.Errorf("text = %q", text)
	}
	if outcomeOf(t, res) != OutcomeError {
		t.Errorf("outcome = %s", outcomeOf(t, res))
	}
}

func TestGateAskTimeoutDefaultsToDeny(t *testing.T) {
	ap := &scriptedApprover{answer: "hang"}
	gate := gateWith(t, ap, 40*time.Millisecond)
	start := time.Now()
	res := gate(context.Background(), request("6", "tools/call", `{"name":"shell","arguments":{"command":"sudo reboot"}}`))
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("gate waited %v; timeout not enforced", elapsed)
	}
	if res.Forward {
		t.Fatal("timed-out call was forwarded")
	}
	_, text, _ := replyFields(t, res.Reply)
	if !strings.Contains(text, "no answer within 40ms") {
		t.Errorf("text = %q", text)
	}
	if outcomeOf(t, res) != OutcomeTimeout {
		t.Errorf("outcome = %s", outcomeOf(t, res))
	}
}

func TestGateNotificationDeniedGetsNoReply(t *testing.T) {
	e, _ := Compile(Spec{IncludeDefaults: boolp(false), Rules: []RuleSpec{{Name: "all", Action: "block"}}})
	gate := NewGate(e, &scriptedApprover{}, time.Second, "test", nil)
	res := gate(context.Background(), []byte(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"x"}}`+"\n"))
	if res.Forward || res.Reply != nil {
		t.Errorf("notification: forward=%v reply=%s, want drop with no reply", res.Forward, res.Reply)
	}
}

func TestGateForwardsNonToolMessages(t *testing.T) {
	ap := &scriptedApprover{answer: "deny"}
	gate := gateWith(t, ap, time.Second)
	for _, line := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n",
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n",
		`{"jsonrpc":"2.0","id":7,"result":{}}` + "\n", // client response to a server request
	} {
		if res := gate(context.Background(), []byte(line)); !res.Forward {
			t.Errorf("%s was not forwarded", line)
		}
	}
	if len(ap.prompts) != 0 {
		t.Error("approver consulted for non-tool messages")
	}
}

func TestGateMalformedMessageIsDropped(t *testing.T) {
	gate := gateWith(t, &scriptedApprover{}, time.Second)
	res := gate(context.Background(), []byte("this is not json\n"))
	if res.Forward {
		t.Fatal("unparseable message forwarded")
	}
	var r struct {
		ID    json.RawMessage `json:"id"`
		Error struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(res.Reply, &r); err != nil {
		t.Fatalf("reply not JSON: %v", err)
	}
	if string(r.ID) != "null" || r.Error.Code != -32700 {
		t.Errorf("reply = %s, want parse error with null id", res.Reply)
	}
}

func TestGateMalformedToolParamsAreBlocked(t *testing.T) {
	ap := &scriptedApprover{answer: "approve"}
	gate := gateWith(t, ap, time.Second)
	res := gate(context.Background(), []byte(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":"oops"}`+"\n"))
	if res.Forward || len(ap.prompts) != 0 {
		t.Errorf("malformed tools/call: forward=%v prompts=%d", res.Forward, len(ap.prompts))
	}
}
