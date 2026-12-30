package policy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jayhanphoon/airlock/internal/event"
	"github.com/jayhanphoon/airlock/internal/proxy"
)

// Outcome values for each policy decision.
const (
	OutcomeAllowed  = "allowed"
	OutcomeBlocked  = "blocked"
	OutcomeApproved = "approved"
	OutcomeDenied   = "denied"
	OutcomeTimeout  = "timeout"
	OutcomeError    = "error"
)

// NewGate returns a proxy.Gate that enforces engine on client requests. Allowed
// calls are forwarded. Blocked calls are refused at once. For ask, the event
// sink first receives an ASKED event, then the approver is consulted with
// askTimeout as the limit, then a second ASKED event records the outcome. Any
// outcome other than an explicit approval is a denial. server names the
// downstream server in events. sink may be nil.
//
// A denied tools/call gets an MCP tool result with isError: true, not a
// JSON-RPC protocol error. The model sees the refusal and can adjust, and the
// client does not treat the connection as broken. Notifications get no reply.
func NewGate(engine *Engine, approver Approver, askTimeout time.Duration, server string, sink event.Sink) proxy.Gate {
	if sink == nil {
		sink = event.Discard
	}
	return func(ctx context.Context, line []byte) proxy.GateResult {
		var env struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(line, &env); err != nil {
			// Not JSON, so there is no id to answer. Drop it and report it.
			return proxy.GateResult{
				Forward: false,
				Reply:   parseErrorReply(),
				Decision: &event.Event{
					Status: event.Blocked, Outcome: OutcomeBlocked, Server: server,
					Reason: "unparseable message", Timestamp: time.Now(),
				},
			}
		}
		if env.Method == "" {
			// A response from the client (for example to a server request). Not a tool call.
			return proxy.GateResult{Forward: true}
		}

		d := engine.Evaluate(env.Method, env.Params)
		base := event.Event{
			Server:    server,
			Tool:      d.Tool,
			Method:    env.Method,
			Rule:      d.Rule,
			Reason:    d.Reason,
			Preview:   d.Preview,
			Timestamp: time.Now(),
		}

		switch d.Action {
		case Allow:
			return forward(base, OutcomeAllowed)

		case Block:
			return refuse(env.ID, base, OutcomeBlocked,
				fmt.Sprintf("rule %q blocks this call", d.Rule), d.Reason)

		case Ask:
			id, err := newPromptID()
			if err != nil {
				return refuse(env.ID, base, OutcomeError, "could not start an approval: "+err.Error(), "")
			}
			deadline := time.Now().Add(askTimeout)
			base.ID = id
			base.Deadline = &deadline
			base.Status = event.Asked
			sink.Emit(base)

			askCtx, cancel := context.WithTimeout(ctx, askTimeout)
			ok, err := approver.Approve(askCtx, Prompt{
				ID:      id,
				Server:  server,
				Tool:    d.Tool,
				Rule:    d.Rule,
				Reason:  d.Reason,
				Preview: d.Preview,
				Timeout: askTimeout,
			})
			timedOut := errors.Is(askCtx.Err(), context.DeadlineExceeded)
			cancel()

			// Record how the prompt ended. The dashboard closes the prompt on this event.
			resolved := base
			resolved.Timestamp = time.Now()
			switch {
			case ok && err == nil:
				resolved.Outcome = OutcomeApproved
			case timedOut:
				resolved.Outcome = OutcomeTimeout
			case err != nil:
				resolved.Outcome = OutcomeError
			default:
				resolved.Outcome = OutcomeDenied
			}
			sink.Emit(resolved)

			switch {
			case ok && err == nil:
				return forward(base, OutcomeApproved)
			case timedOut:
				return refuse(env.ID, base, OutcomeTimeout,
					fmt.Sprintf("no answer within %s", askTimeout), d.Reason)
			case err != nil:
				return refuse(env.ID, base, OutcomeError,
					fmt.Sprintf("approval dialog unavailable: %v", err), d.Reason)
			default:
				return refuse(env.ID, base, OutcomeDenied,
					"the user denied this call", d.Reason)
			}
		}

		// Unknown action: fail closed.
		return refuse(env.ID, base, OutcomeBlocked, "unknown policy action", "")
	}
}

// newPromptID returns a random 128-bit id. Approval endpoints accept only ids
// that were issued, so they must not be guessable.
func newPromptID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// forward allows the call. The proxy emits ALLOWED once the response arrives.
func forward(base event.Event, outcome string) proxy.GateResult {
	base.Status = event.Allowed
	base.Outcome = outcome
	return proxy.GateResult{Forward: true, Decision: &base}
}

// refuse drops the message and replies with a tool error if it has an id. why
// says what happened; reason is the rule's configured explanation, if any.
func refuse(id json.RawMessage, base event.Event, outcome, why, reason string) proxy.GateResult {
	base.Status = event.Blocked
	base.Outcome = outcome
	text := "Blocked by airlock: " + why + "."
	if reason != "" {
		text += " " + reason + "."
	}
	res := proxy.GateResult{Forward: false, Decision: &base}
	if len(id) > 0 {
		res.Reply = toolErrorReply(id, text)
	}
	return res
}

// toolErrorReply builds a JSON-RPC response whose result is a tool error.
func toolErrorReply(id json.RawMessage, text string) []byte {
	type content struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	body := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  struct {
			Content []content `json:"content"`
			IsError bool      `json:"isError"`
		} `json:"result"`
	}{JSONRPC: "2.0", ID: id}
	body.Result.Content = []content{{Type: "text", Text: text}}
	body.Result.IsError = true

	b, _ := json.Marshal(body) // fixed struct shape: cannot fail
	return append(b, '\n')
}

// parseErrorReply is the standard JSON-RPC parse error (-32700) with id null.
func parseErrorReply() []byte {
	return []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"airlock: unparseable message blocked"}}` + "\n")
}
