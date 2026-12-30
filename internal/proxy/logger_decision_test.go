package proxy

import (
	"bytes"
	"strings"
	"testing"

	"github.com/jayhanphoon/airlock/internal/event"
)

func TestDecisionLogOmitsArgumentPreview(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(&buf)
	err := l.Decision(event.Event{
		ID: "p1", Status: event.Asked, Outcome: "approved", Server: "s", Tool: "run",
		Rule: "r", Preview: "rm -rf /tmp/secret-customer-list.csv",
	})
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "secret-customer-list") || strings.Contains(out, "Preview") || strings.Contains(out, "preview") {
		t.Errorf("log line leaks the preview: %s", out)
	}
	if !strings.Contains(out, `"outcome":"approved"`) || !strings.Contains(out, `"event":"policy"`) {
		t.Errorf("log line missing decision fields: %s", out)
	}
}
