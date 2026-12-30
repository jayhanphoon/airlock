// Package jsonrpc classifies JSON-RPC 2.0 messages for logging and, later,
// policy decisions. It never rewrites bytes: callers forward the original line.
package jsonrpc

import (
	"bytes"
	"encoding/json"
)

// Kind is the JSON-RPC 2.0 message category.
type Kind string

const (
	KindRequest      Kind = "request"      // method + id
	KindNotification Kind = "notification" // method, no id
	KindResponse     Kind = "response"     // id + result or error
	KindInvalid      Kind = "invalid"      // not valid JSON or not a JSON-RPC shape
)

// Message is the subset of a JSON-RPC 2.0 envelope needed for classification.
type Message struct {
	Kind   Kind
	Method string
	// ID is the raw JSON id (string, number or null). Empty when absent.
	ID json.RawMessage
}

type envelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  *string         `json:"method"`
	Result  json.RawMessage `json:"result"`
	Error   json.RawMessage `json:"error"`
}

// Classify inspects one newline-delimited message. It never fails: anything
// that does not fit JSON-RPC 2.0 is reported as KindInvalid.
func Classify(line []byte) Message {
	line = bytes.TrimSpace(line)
	var env envelope
	if err := json.Unmarshal(line, &env); err != nil {
		return Message{Kind: KindInvalid}
	}
	if env.JSONRPC != "2.0" {
		return Message{Kind: KindInvalid}
	}
	hasID := len(env.ID) > 0 && !bytes.Equal(env.ID, []byte("null"))

	if env.Method != nil {
		if hasID {
			return Message{Kind: KindRequest, Method: *env.Method, ID: env.ID}
		}
		return Message{Kind: KindNotification, Method: *env.Method}
	}
	if len(env.ID) > 0 && (len(env.Result) > 0 || len(env.Error) > 0) {
		return Message{Kind: KindResponse, ID: env.ID}
	}
	return Message{Kind: KindInvalid}
}
