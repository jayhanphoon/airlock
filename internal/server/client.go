package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/jayhanphoon/airlock/internal/event"
	"github.com/jayhanphoon/airlock/internal/policy"
)

const (
	clientQueue = 256 // queued messages before events are dropped rather than slow the proxy
	// ingestTimeout bounds one event post. It does not apply to Approve: a human
	// may take the whole approval window to answer, and that wait is bounded by
	// the caller's context instead.
	ingestTimeout = 3 * time.Second
)

// Client publishes a proxy's events to a hub running in another process. It
// implements Dashboard.
//
// Events are queued and sent by one goroutine, so a slow or missing hub never
// delays a tool call. When the queue is full, events are dropped and counted.
// Approvals are not queued: Ask is a synchronous request.
type Client struct {
	base  string
	token string
	http  *http.Client

	queue   chan ingestBody
	done    chan struct{}
	closeMu sync.Mutex
	closed  bool
}

// NewClient connects to the hub at base (for example http://127.0.0.1:7432)
// and starts the sender goroutine. Call Close to flush it.
func NewClient(base, token string) *Client {
	c := &Client{
		base:  base,
		token: token,
		http:  &http.Client{Timeout: 0}, // Ask bounds its own wait via ctx
		queue: make(chan ingestBody, clientQueue),
		done:  make(chan struct{}),
	}
	go c.run()
	return c
}

// Emit queues an event for the hub. It never blocks.
func (c *Client) Emit(e event.Event) {
	c.enqueue(ingestBody{Kind: "event", Event: &e})
}

// ServerUp queues a notice that this proxy is running.
func (c *Client) ServerUp(name string, rules []RuleInfo) {
	c.enqueue(ingestBody{Kind: "server_up", Server: name, Rules: rules})
}

// ServerDown queues a notice that this proxy has stopped.
func (c *Client) ServerDown(name string) {
	c.enqueue(ingestBody{Kind: "server_down", Server: name})
}

func (c *Client) enqueue(m ingestBody) {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	if c.closed {
		return
	}
	select {
	case c.queue <- m:
	default:
		// Dropped: the hub is slow or gone. The traffic log still has the record.
	}
}

func (c *Client) run() {
	defer close(c.done)
	for m := range c.queue {
		// Best effort. A failed send is not retried, because the traffic log
		// still has every event. The timeout keeps a hung hub from stalling the
		// queue until it fills and events start being dropped.
		ctx, cancel := context.WithTimeout(context.Background(), ingestTimeout)
		_ = c.post(ctx, "/api/ingest", m, nil)
		cancel()
	}
}

// Close stops accepting events, sends what is queued, and waits for ctx to end.
func (c *Client) Close(ctx context.Context) error {
	c.closeMu.Lock()
	if !c.closed {
		c.closed = true
		close(c.queue)
	}
	c.closeMu.Unlock()
	select {
	case <-c.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Approve implements policy.Approver by asking the hub, which waits for the
// dashboard. An error means the hub gave no answer; the caller then falls back
// to its other approvers.
func (c *Client) Approve(ctx context.Context, p policy.Prompt) (bool, error) {
	var out struct {
		Approved bool `json:"approved"`
	}
	req := askBody{
		ID: p.ID, Server: p.Server, Tool: p.Tool, Rule: p.Rule,
		Reason: p.Reason, Preview: p.Preview, TimeoutMs: p.Timeout.Milliseconds(),
	}
	if err := c.post(ctx, "/api/ask", req, &out); err != nil {
		return false, err
	}
	return out.Approved, nil
}

func (c *Client) post(ctx context.Context, path string, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderToken, c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("hub: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return fmt.Errorf("hub: %s: %s", resp.Status, bytes.TrimSpace(msg))
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Ping reports whether a hub at base answers /healthz. It is used to decide
// whether this process should host the dashboard or connect to one.
func Ping(ctx context.Context, base string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	if resp.StatusCode != http.StatusOK || string(bytes.TrimSpace(body)) != "airlock" {
		return errors.New("not an airlock hub")
	}
	return nil
}
