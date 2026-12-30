// Package server is the local dashboard hub. It keeps recent events and
// metrics, streams them to the browser over Server-Sent Events, and resolves
// approval prompts. Proxies in other processes reach it over loopback HTTP
// (see client.go). Every method is safe for concurrent use.
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jayhanphoon/airlock/internal/event"
	"github.com/jayhanphoon/airlock/internal/policy"
)

const (
	recentLimit   = 500 // events kept for the snapshot sent to a new browser
	subscriberBuf = 64  // queued messages per browser before it is dropped as too slow
)

// Dashboard is what a proxy publishes to. Both the in-process hub and the
// remote client implement it.
type Dashboard interface {
	event.Sink
	ServerUp(name string, rules []RuleInfo)
	ServerDown(name string)
}

// RuleInfo is a policy rule as the dashboard shows it.
type RuleInfo struct {
	Name   string `json:"name"`
	Action string `json:"action"`
	Tool   string `json:"tool,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// ServerInfo is one downstream server that has a live proxy.
type ServerInfo struct {
	Name  string     `json:"name"`
	Since time.Time  `json:"since"`
	Rules []RuleInfo `json:"rules"`
}

// Metrics are lifetime counters since the hub started.
type Metrics struct {
	Allowed         int     `json:"allowed"`
	Blocked         int     `json:"blocked"`
	Asked           int     `json:"asked"`
	Redacted        int     `json:"redacted"`         // responses that had secrets removed
	RedactedSecrets int     `json:"redacted_secrets"` // individual secrets removed
	AvgLatencyMs    float64 `json:"avg_latency_ms"`   // over allowed calls
}

// Status is the body of GET /api/status.
type Status struct {
	Started  time.Time     `json:"started"`
	Servers  []ServerInfo  `json:"servers"`
	Defaults []RuleInfo    `json:"defaults"`
	Metrics  Metrics       `json:"metrics"`
	Pending  []event.Event `json:"pending"`
}

// Hub is the in-process dashboard state.
type Hub struct {
	mu         sync.Mutex
	started    time.Time
	defaults   []RuleInfo
	recent     []event.Event
	servers    map[string]ServerInfo
	pending    map[string]event.Event   // open ASKED prompts, by id
	waiters    map[string]chan bool     // hub-side approvals waiting for a decision
	subs       map[chan []byte]struct{} // browser connections
	simPrompts map[string]bool          // simulated prompts still open
	metrics    Metrics
	latSum     float64
	latCount   int
}

// NewHub returns an empty hub. defaults is the built-in rule list shown in the status.
func NewHub(defaults []RuleInfo) *Hub {
	return &Hub{
		started:    time.Now(),
		defaults:   defaults,
		servers:    make(map[string]ServerInfo),
		pending:    make(map[string]event.Event),
		waiters:    make(map[string]chan bool),
		simPrompts: make(map[string]bool),
		subs:       make(map[chan []byte]struct{}),
	}
}

// Emit records an event and sends it to every connected browser.
func (h *Hub) Emit(e event.Event) {
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now()
	}
	h.mu.Lock()
	h.record(e)
	h.mu.Unlock()
	h.broadcast(message{Type: "event", Event: &e})
}

// record updates counters, the recent list and the pending set. The caller holds h.mu.
func (h *Hub) record(e event.Event) {
	h.recent = append(h.recent, e)
	if over := len(h.recent) - recentLimit; over > 0 {
		h.recent = h.recent[over:]
	}
	m := &h.metrics
	switch e.Status {
	case event.Allowed:
		m.Allowed++
		h.latSum += e.LatencyMs
		h.latCount++
		m.AvgLatencyMs = h.latSum / float64(h.latCount)
	case event.Blocked:
		m.Blocked++
	case event.Redacted:
		m.Redacted++
		m.RedactedSecrets += e.Redacted
	case event.Asked:
		if e.Outcome == "" {
			m.Asked++
			h.pending[e.ID] = e
		} else {
			delete(h.pending, e.ID)
		}
	}
}

// Approve implements policy.Approver for an approval held by this hub. It waits
// until Decide is called for the prompt, or until ctx ends, which is a denial.
// The prompt's ASKED event is emitted by the gate, not here.
func (h *Hub) Approve(ctx context.Context, p policy.Prompt) (bool, error) {
	if p.ID == "" {
		return false, errors.New("approval prompt has no id")
	}
	ch := make(chan bool, 1)
	h.mu.Lock()
	h.waiters[p.ID] = ch
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.waiters, p.ID)
		h.mu.Unlock()
	}()

	select {
	case ok := <-ch:
		return ok, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// Decide resolves an open prompt. It returns false if no approval is waiting
// for id: it was already answered, timed out, or never existed.
func (h *Hub) Decide(id string, approve bool) bool {
	h.mu.Lock()
	ch, ok := h.waiters[id]
	if ok {
		delete(h.waiters, id)
	}
	h.mu.Unlock()
	if !ok {
		return h.resolveSim(id, approve, "")
	}
	ch <- approve // buffered, and only one sender per id
	return true
}

// ServerUp records that a proxy for name is running with the given rules.
func (h *Hub) ServerUp(name string, rules []RuleInfo) {
	h.mu.Lock()
	h.servers[name] = ServerInfo{Name: name, Since: time.Now(), Rules: rules}
	h.mu.Unlock()
	h.broadcast(message{Type: "servers"})
}

// ServerDown removes a server that has stopped.
func (h *Hub) ServerDown(name string) {
	h.mu.Lock()
	delete(h.servers, name)
	h.mu.Unlock()
	h.broadcast(message{Type: "servers"})
}

// Status returns a copy of the current state.
func (h *Hub) Status() Status {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := Status{
		Started:  h.started,
		Defaults: append([]RuleInfo(nil), h.defaults...),
		Metrics:  h.metrics,
		Servers:  make([]ServerInfo, 0, len(h.servers)),
		Pending:  make([]event.Event, 0, len(h.pending)),
	}
	for _, s := range h.servers {
		st.Servers = append(st.Servers, s)
	}
	for _, p := range h.pending {
		st.Pending = append(st.Pending, p)
	}
	return st
}

// Snapshot returns the recent events, oldest first.
func (h *Hub) Snapshot() []event.Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]event.Event(nil), h.recent...)
}

// Scenarios are the fake traffic that Simulate can produce.
const (
	ScenarioEnvLeak    = "env-leak"    // a response with secrets removed
	ScenarioRmRf       = "rm-rf"       // a root delete, blocked by rule
	ScenarioSudoPrompt = "sudo-prompt" // an approval prompt the user can answer
	simPromptTimeout   = 30 * time.Second
)

// Simulate emits fake traffic for a demo scenario. Events are marked Simulated
// and never reach a downstream server. A simulated prompt is answered through
// Decide like a real one. If nobody answers, it times out and is denied.
func (h *Hub) Simulate(scenario string) error {
	now := time.Now()
	switch scenario {
	case ScenarioEnvLeak:
		h.Emit(event.Event{
			Status: event.Redacted, Server: "demo", Tool: "read_file", Method: "tools/call",
			Redacted: 3, Reason: "OPENAI_API_KEY, AWS_SECRET_ACCESS_KEY, DATABASE_URL password",
			LatencyMs: 3.1, Timestamp: now, Simulated: true,
		})
	case ScenarioRmRf:
		h.Emit(event.Event{
			Status: event.Blocked, Outcome: "blocked", Server: "demo", Tool: "run_shell", Method: "tools/call",
			Rule: "block-recursive-root-delete", Reason: "recursive delete of the root or home directory is never allowed",
			Preview: "rm -rf /", Timestamp: now, Simulated: true,
		})
	case ScenarioSudoPrompt:
		id, err := simID()
		if err != nil {
			return err
		}
		deadline := now.Add(simPromptTimeout)
		h.mu.Lock()
		h.simPrompts[id] = true
		h.mu.Unlock()
		h.Emit(event.Event{
			ID: id, Status: event.Asked, Server: "demo", Tool: "run_shell", Method: "tools/call",
			Rule: "ask-destructive-shell", Reason: "destructive shell command (sudo)",
			Preview: "sudo chmod -R 777 /etc", Deadline: &deadline, Timestamp: now, Simulated: true,
		})
		time.AfterFunc(simPromptTimeout, func() { h.resolveSim(id, false, "timeout") })
	default:
		return fmt.Errorf("unknown scenario %q", scenario)
	}
	return nil
}

// resolveSim closes a simulated prompt if it is still open. The first caller
// wins, so the timer and a user's answer cannot both resolve it. An empty
// outcome means the user answered: approve or deny.
func (h *Hub) resolveSim(id string, approve bool, outcome string) bool {
	h.mu.Lock()
	if !h.simPrompts[id] {
		h.mu.Unlock()
		return false
	}
	delete(h.simPrompts, id)
	h.mu.Unlock()

	if outcome == "" {
		outcome = "denied"
		if approve {
			outcome = "approved"
		}
	}
	h.Emit(event.Event{ID: id, Status: event.Asked, Outcome: outcome, Server: "demo",
		Tool: "run_shell", Method: "tools/call", Simulated: true})
	if approve {
		h.Emit(event.Event{Status: event.Allowed, Outcome: outcome, Server: "demo", Tool: "run_shell",
			Method: "tools/call", LatencyMs: 12, Simulated: true})
	} else {
		h.Emit(event.Event{Status: event.Blocked, Outcome: outcome, Server: "demo", Tool: "run_shell",
			Method: "tools/call", Reason: "the simulated call did not run", Simulated: true})
	}
	return true
}

func simID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "sim-" + hex.EncodeToString(b), nil
}

// message is one frame sent to browsers.
type message struct {
	Type   string        `json:"type"`
	Event  *event.Event  `json:"event,omitempty"`
	Events []event.Event `json:"events,omitempty"`
}

// Subscribe registers a browser. It returns the channel of encoded frames and
// a cancel function. Frames are dropped for a browser that falls behind, and
// it resynchronises by reconnecting.
func (h *Hub) Subscribe() (<-chan []byte, func()) {
	ch := make(chan []byte, subscriberBuf)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	cancel := func() {
		h.mu.Lock()
		if _, ok := h.subs[ch]; ok {
			delete(h.subs, ch)
			close(ch)
		}
		h.mu.Unlock()
	}
	return ch, cancel
}

func (h *Hub) broadcast(m message) {
	frame, err := json.Marshal(m)
	if err != nil {
		return // fixed shapes: cannot fail
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- frame:
		default:
			// Too slow. Drop this frame; the browser will notice the gap on its next status refresh.
		}
	}
}

// DefaultAddr is where the dashboard listens. It is loopback only.
const DefaultAddr = "127.0.0.1:7432"

// RulesFrom converts policy rules to the form the dashboard shows.
func RulesFrom(specs []policy.RuleSpec) []RuleInfo {
	out := make([]RuleInfo, 0, len(specs))
	for _, r := range specs {
		tool := r.Tool
		if tool == "" && r.ToolRegex != "" {
			tool = "~" + r.ToolRegex
		}
		out = append(out, RuleInfo{Name: r.Name, Action: r.Action, Tool: tool, Reason: r.Reason})
	}
	return out
}
