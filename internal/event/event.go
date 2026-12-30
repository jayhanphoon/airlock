// Package event defines the records that the proxy, policy gate and dashboard
// hub exchange. It has no dependencies so every layer can import it.
package event

import "time"

// Status is what happened to a tool call or a response.
type Status string

const (
	Allowed  Status = "ALLOWED"  // a tool call was forwarded and its response came back
	Blocked  Status = "BLOCKED"  // a tool call was refused (rule, denial, timeout or error)
	Asked    Status = "ASKED"    // a tool call is waiting for a human decision
	Redacted Status = "REDACTED" // a response had secrets removed
)

// Event is one thing that happened. Fields that do not apply are omitted.
type Event struct {
	// ID links an ASKED event to the decision that resolves it.
	ID        string     `json:"id,omitempty"`
	Status    Status     `json:"status"`
	Outcome   string     `json:"outcome,omitempty"` // allowed, approved, denied, timeout, error, blocked
	Server    string     `json:"server"`
	Tool      string     `json:"tool,omitempty"`
	Method    string     `json:"method,omitempty"`
	Rule      string     `json:"rule,omitempty"`
	Reason    string     `json:"reason,omitempty"`
	Preview   string     `json:"preview,omitempty"`
	Timestamp time.Time  `json:"timestamp"`
	LatencyMs float64    `json:"latency_ms"`
	Redacted  int        `json:"redacted"`
	Deadline  *time.Time `json:"deadline,omitempty"` // when an ASKED prompt expires
	Simulated bool       `json:"simulated,omitempty"`
}

// Sink receives events. Emit must not block for long: a slow dashboard must
// never slow a tool call down.
type Sink interface {
	Emit(Event)
}

// Discard is a Sink that drops every event.
var Discard Sink = discard{}

type discard struct{}

func (discard) Emit(Event) {}
