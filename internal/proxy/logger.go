package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"sync"
	"time"

	"mcp-guard/internal/jsonrpc"
)

// Direction says which way a message travelled through the proxy.
type Direction string

const (
	ClientToServer Direction = "client->server"
	ServerToClient Direction = "server->client"
)

// Logger writes one JSON object per line describing each forwarded message.
// It is safe for concurrent use. Its writer must never be the proxy's stdout.
type Logger struct {
	mu  sync.Mutex
	w   io.Writer
	now func() time.Time
}

// NewLogger returns a Logger that writes JSON lines to w.
func NewLogger(w io.Writer) *Logger {
	return &Logger{w: w, now: time.Now}
}

// entry is one log line. Raw is the message exactly as forwarded.
type entry struct {
	TS     string          `json:"ts"`
	Dir    Direction       `json:"dir"`
	Kind   jsonrpc.Kind    `json:"kind"`
	Method string          `json:"method,omitempty"`
	ID     json.RawMessage `json:"id,omitempty"`
	Bytes  int             `json:"bytes"`
	Raw    string          `json:"raw"`
}

// Log records one message. A nil Logger is a no-op.
func (l *Logger) Log(dir Direction, line []byte) error {
	if l == nil {
		return nil
	}
	msg := jsonrpc.Classify(line)
	e := entry{
		TS:     l.now().UTC().Format(time.RFC3339Nano),
		Dir:    dir,
		Kind:   msg.Kind,
		Method: msg.Method,
		ID:     msg.ID,
		Bytes:  len(line),
		Raw:    string(trimNewline(line)),
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // keep "->" readable in the log
	if err := enc.Encode(e); err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	_, err := l.w.Write(buf.Bytes())
	return err
}

// Event appends a non-message record (for example a policy decision) as one
// JSON line with a timestamp. Keys are sorted by encoding/json.
func (l *Logger) Event(fields map[string]any) error {
	if l == nil {
		return nil
	}
	rec := make(map[string]any, len(fields)+1)
	for k, v := range fields {
		rec[k] = v
	}
	rec["ts"] = l.now().UTC().Format(time.RFC3339Nano)

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rec); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err := l.w.Write(buf.Bytes())
	return err
}

func trimNewline(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}
