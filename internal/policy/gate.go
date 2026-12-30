package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"mcp-guard/internal/proxy"
)

// Outcome values written to the traffic log for each policy decision.
const (
	OutcomeAllowed  = "allowed"
	OutcomeBlocked  = "blocked"
	OutcomeApproved = "approved"
	OutcomeDenied   = "denied"
	OutcomeTimeout  = "timeout"
	OutcomeError    = "error"
)

// NewGate returns a proxy.Gate that enforces engine on client requests. Allowed
// calls are forwarded. Blocked calls are refused immediately. For ask, the
// approver is consulted with askTimeout as the limit. Any outcome other than an
// explicit approval is a denial.
//
// A denied tools/call gets an MCP tool result with isError: true, not a
// JSON-RPC protocol error. The model sees the refusal and can adjust, and the
// client does not treat the connection as broken. Notifications get no reply.
func NewGate(engine *Engine, approver Approver, askTimeout time.Duration) proxy.Gate {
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
				Event:   map[string]any{"event": "policy", "outcome": OutcomeBlocked, "reason": "unparseable message"},
			}
		}
		if env.Method == "" {
			// A response from the client (for example to a server request). Not a tool call.
			return proxy.GateResult{Forward: true}
		}

		d := engine.Evaluate(env.Method, env.Params)
		base := map[string]any{
			"event":  "policy",
			"method": env.Method,
			"tool":   d.Tool,
			"action": string(d.Action),
			"rule":   d.Rule,
		}
		if len(env.ID) > 0 {
			base["id"] = json.RawMessage(env.ID)
		}

		switch d.Action {
		case Allow:
			return forwardWith(base, OutcomeAllowed)

		case Block:
			return refuse(env.ID, base, OutcomeBlocked,
				fmt.Sprintf("rule %q blocks this call", d.Rule), d.Reason)

		case Ask:
			askCtx, cancel := context.WithTimeout(ctx, askTimeout)
			ok, err := approver.Approve(askCtx, Prompt{
				Tool:    d.Tool,
				Rule:    d.Rule,
				Reason:  d.Reason,
				Preview: d.Preview,
				Timeout: askTimeout,
			})
			timedOut := errors.Is(askCtx.Err(), context.DeadlineExceeded)
			cancel()

			switch {
			case ok && err == nil:
				return forwardWith(base, OutcomeApproved)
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

func forwardWith(base map[string]any, outcome string) proxy.GateResult {
	base["outcome"] = outcome
	return proxy.GateResult{Forward: true, Event: base}
}

// refuse drops the message. It replies with a tool error if the message has an
// id, and logs the outcome. why says what happened; reason is the rule's
// configured explanation, if any.
func refuse(id json.RawMessage, base map[string]any, outcome, why, reason string) proxy.GateResult {
	base["outcome"] = outcome
	text := "Blocked by mcp-guard: " + why + "."
	if reason != "" {
		text += " " + reason + "."
	}
	res := proxy.GateResult{Forward: false, Event: base}
	if len(id) > 0 {
		res.Reply = toolErrorReply(id, text)
	}
	return res
}

// toolErrorReply builds a JSON-RPC response whose result is a tool error.
func toolErrorReply(id json.RawMessage, text string) []byte {
	body := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}{JSONRPC: "2.0", ID: id}
	body.Result.Content = []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}{{Type: "text", Text: text}}
	body.Result.IsError = true

	b, _ := json.Marshal(body) // fixed struct shape: cannot fail
	return append(b, '\n')
}

// parseErrorReply is the standard JSON-RPC parse error (-32700) with id null.
func parseErrorReply() []byte {
	return []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"mcp-guard: unparseable message blocked"}}` + "\n")
}
