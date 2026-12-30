// Package proxy runs one downstream stdio MCP server and forwards
// newline-delimited JSON-RPC between it and an MCP client.
//
// Stream rules (see CLAUDE.md):
//   - clientOut carries only protocol lines: downstream responses, and any
//     replies the Gate writes in place of a forwarded request.
//   - downstream stderr goes to Spec.Stderr, never to clientOut.
//   - every write to clientOut goes through one locked writer, so lines from
//     the two directions never interleave.
package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"

	"mcp-guard/internal/jsonrpc"
)

// Filter may rewrite a server -> client message before it is logged and sent
// to the client. For a response, method is the method of the request it
// answers, or "" if that request is unknown. Returning line unchanged forwards
// it byte for byte.
type Filter func(kind jsonrpc.Kind, method string, line []byte) []byte

// GateResult is the Gate's decision about one client -> server message.
type GateResult struct {
	// Forward sends the message to the downstream server. When false the
	// message is dropped.
	Forward bool
	// Reply, when non-empty, is written to the client. It is used when the
	// message is not forwarded, so the client does not wait forever.
	Reply []byte
	// Event, when non-nil, is appended to the traffic log.
	Event map[string]any
}

// Gate decides what happens to a client -> server message. It may block, for
// example while the user approves a tool call. While it blocks, the client
// stream is paused: later client messages wait in order.
type Gate func(ctx context.Context, line []byte) GateResult

// Spec describes the downstream server to spawn.
type Spec struct {
	Command string
	Args    []string
	Env     map[string]string // added on top of the parent environment
	Dir     string            // working directory; empty means inherit
	Stderr  io.Writer         // downstream stderr; nil discards it
	Filter  Filter            // optional; nil forwards server messages unchanged
	Gate    Gate              // optional; nil forwards every client message
}

// Run starts the downstream server and forwards messages until the
// downstream stdout closes (the server finished), then waits for it to exit.
//
// client is the MCP client's side of stdin; clientOut is its side of stdout.
// When client reaches EOF, the downstream's stdin is closed so the server can
// shut down. Run returns the downstream exit error, if any.
//
// The log records what is forwarded. When a Filter redacts a message, the log
// holds the redacted version, so secrets are not copied into the log.
func Run(ctx context.Context, spec Spec, client io.Reader, clientOut io.Writer, logger *Logger) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	cmd := exec.CommandContext(ctx, spec.Command, spec.Args...)
	cmd.Env = mergeEnv(os.Environ(), spec.Env)
	cmd.Dir = spec.Dir
	cmd.Stderr = spec.Stderr
	if cmd.Stderr == nil {
		cmd.Stderr = io.Discard
	}

	serverIn, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("stdin pipe: %w", err)
	}
	serverOut, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %q: %w", spec.Command, err)
	}

	out := &syncWriter{w: clientOut}
	pending := newPendingRequests()

	// client -> server. Runs until client EOF; then closes downstream stdin.
	// It is not waited on: if the server exits first, this goroutine ends
	// when the client closes its stream or the process exits.
	go func() {
		defer serverIn.Close()
		if err := clientToServer(ctx, client, serverIn, out, spec, logger, pending); err != nil {
			warnf(spec.Stderr, "client -> server stopped: %v", err)
		}
	}()

	// server -> client, on this goroutine.
	s2cErr := forward(bufio.NewReader(serverOut), out, ServerToClient, logger, spec.Stderr,
		func(line []byte) []byte {
			msg := jsonrpc.Classify(line)
			method := ""
			if msg.Kind == jsonrpc.KindResponse {
				method = pending.take(msg.ID)
			}
			if spec.Filter != nil {
				return spec.Filter(msg.Kind, method, line)
			}
			return line
		})
	if s2cErr != nil {
		// The client cannot receive more output; stop the server.
		cancel()
	}

	waitErr := cmd.Wait()
	if s2cErr != nil {
		return fmt.Errorf("forward to client: %w", s2cErr)
	}
	if waitErr != nil && !errors.Is(ctx.Err(), context.Canceled) {
		return fmt.Errorf("downstream: %w", waitErr)
	}
	return nil
}

// clientToServer reads client messages in order. Each one passes through the
// Gate. Forwarded messages are logged and written to server. Dropped messages
// are answered with the Gate's reply on out, if it has one.
func clientToServer(ctx context.Context, client io.Reader, server io.Writer, out io.Writer,
	spec Spec, logger *Logger, pending *pendingRequests) error {
	r := bufio.NewReader(client)
	for {
		line, readErr := r.ReadBytes('\n')
		if len(line) > 0 {
			if err := handleClientLine(ctx, line, server, out, spec, logger, pending); err != nil {
				return err
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}
	}
}

func handleClientLine(ctx context.Context, line []byte, server io.Writer, out io.Writer,
	spec Spec, logger *Logger, pending *pendingRequests) error {
	res := GateResult{Forward: true}
	if spec.Gate != nil {
		res = spec.Gate(ctx, line)
	}
	if res.Event != nil {
		if err := logger.Event(res.Event); err != nil {
			warnf(spec.Stderr, "log write failed: %v", err)
		}
	}
	if !res.Forward {
		if len(res.Reply) > 0 {
			if _, err := out.Write(res.Reply); err != nil {
				return err
			}
		}
		return nil
	}

	if msg := jsonrpc.Classify(line); msg.Kind == jsonrpc.KindRequest {
		pending.add(msg.ID, msg.Method)
	}
	if err := logger.Log(ClientToServer, line); err != nil {
		warnf(spec.Stderr, "log write failed: %v", err)
	}
	_, err := server.Write(line)
	return err
}

// forward copies newline-delimited messages from r to w. Each line passes
// through handle first, which may rewrite it; the result is logged and written.
// Lines are read with ReadBytes, not bufio.Scanner, so messages of any length
// pass through intact. A final line without a newline is forwarded as-is.
// Logging failures are reported to warn but do not stop traffic.
func forward(r *bufio.Reader, w io.Writer, dir Direction, logger *Logger, warn io.Writer, handle func([]byte) []byte) error {
	for {
		line, readErr := r.ReadBytes('\n')
		if len(line) > 0 {
			out := handle(line)
			if err := logger.Log(dir, out); err != nil {
				warnf(warn, "log write failed: %v", err)
			}
			if _, err := w.Write(out); err != nil {
				return err
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}
	}
}

// syncWriter serialises writes so each protocol line is written whole.
type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func warnf(w io.Writer, format string, args ...any) {
	if w != nil {
		fmt.Fprintf(w, "mcp-guard: "+format+"\n", args...)
	}
}

// pendingRequests maps request ids to methods so a response can be matched to
// the method that produced it.
type pendingRequests struct {
	mu      sync.Mutex
	methods map[string]string
}

func newPendingRequests() *pendingRequests {
	return &pendingRequests{methods: make(map[string]string)}
}

func (p *pendingRequests) add(id json.RawMessage, method string) {
	if len(id) == 0 {
		return
	}
	p.mu.Lock()
	p.methods[string(id)] = method
	p.mu.Unlock()
}

// take returns the method for id and forgets it, or "" if unknown.
func (p *pendingRequests) take(id json.RawMessage) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	m, ok := p.methods[string(id)]
	if ok {
		delete(p.methods, string(id))
	}
	return m
}

// mergeEnv returns base with overrides applied. Later entries win.
func mergeEnv(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	out = append(out, base...)
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}
