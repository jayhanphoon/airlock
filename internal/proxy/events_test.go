package proxy

import (
	"bytes"
	"context"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/jayhanphoon/airlock/internal/dlp"
	"github.com/jayhanphoon/airlock/internal/event"
)

type sinkRecorder struct {
	mu     sync.Mutex
	events []event.Event
}

func (s *sinkRecorder) Emit(e event.Event) {
	s.mu.Lock()
	s.events = append(s.events, e)
	s.mu.Unlock()
}

func (s *sinkRecorder) byStatus(st event.Status) []event.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []event.Event
	for _, e := range s.events {
		if e.Status == st {
			out = append(out, e)
		}
	}
	return out
}

// A forwarded tools/call emits ALLOWED when its response arrives, with the
// tool name and a latency. A redacted response also emits REDACTED with the count.
func TestEventsForAllowedCallAndRedaction(t *testing.T) {
	const secret = "sk-proj-FAKE0123456789abcdefFAKE0123456789"
	payload := `{"content":[{"type":"text","text":"OPENAI_API_KEY=` + secret + `"}]}`

	var stdout, stderr, logBuf bytes.Buffer
	sink := &sinkRecorder{}
	gate := func(_ context.Context, line []byte) GateResult {
		if strings.Contains(string(line), `"tools/call"`) {
			return GateResult{Forward: true, Decision: &event.Event{Status: event.Allowed, Server: "fake", Tool: "env", Method: "tools/call"}}
		}
		return GateResult{Forward: true}
	}
	scrub := dlp.New()
	spec := Spec{
		Name:    "fake",
		Command: os.Args[0],
		Env:     map[string]string{helperEnv: "respond", "MCP_GUARD_TEST_PAYLOAD": payload},
		Stderr:  &stderr,
		Filter:  scrub.Filter,
		Gate:    gate,
		Events:  sink,
	}
	input := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"env"}}` + "\n"

	if err := Run(context.Background(), spec, strings.NewReader(input), &stdout, NewLogger(&logBuf)); err != nil {
		t.Fatalf("Run: %v", err)
	}

	allowed := sink.byStatus(event.Allowed)
	if len(allowed) != 1 {
		t.Fatalf("ALLOWED events = %d, want 1", len(allowed))
	}
	if a := allowed[0]; a.Tool != "env" || a.Server != "fake" || a.LatencyMs < 0 || a.Timestamp.IsZero() {
		t.Errorf("ALLOWED event = %+v", a)
	}

	redacted := sink.byStatus(event.Redacted)
	if len(redacted) != 1 {
		t.Fatalf("REDACTED events = %d, want 1", len(redacted))
	}
	if redacted[0].Redacted < 1 || redacted[0].Tool != "env" || redacted[0].Server != "fake" {
		t.Errorf("REDACTED event = %+v", redacted[0])
	}
	if strings.Contains(stdout.String(), secret) {
		t.Error("secret reached the client")
	}
}
