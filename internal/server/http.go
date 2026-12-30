package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/jayhanphoon/airlock/internal/event"
	"github.com/jayhanphoon/airlock/internal/policy"
)

// Header names. Browser POSTs must send HeaderUI, which a cross-site page cannot
// do without a CORS preflight that this server never grants.
const (
	HeaderToken = "X-Airlock-Token"
	HeaderUI    = "X-Airlock-UI"
)

const maxBody = 1 << 20

// Handler serves the hub over HTTP.
//
// Two kinds of caller use it:
//   - the browser dashboard: GET /api/events, GET /api/status, POST
//     /api/approve/{id} and POST /api/simulate. These require a loopback Host
//     header, a loopback Origin if one is sent, and for POSTs the HeaderUI header.
//   - airlock proxies in other processes: POST /api/ingest and POST /api/ask.
//     These require the shared token in HeaderToken.
//
// /healthz and the static dashboard need no token. Host checks block DNS
// rebinding. The token stops other local users and processes from injecting
// events or approving calls.
type Handler struct {
	hub   *Hub
	token string
	ui    fs.FS
	hosts map[string]bool // allowed Host and Origin values
}

// NewHandler returns the HTTP handler for hub. addr is the address the server
// listens on, used to build the allowed Host values. token authenticates
// proxies. ui holds the dashboard files, with index.html at the root.
func NewHandler(hub *Hub, addr, token string, ui fs.FS) http.Handler {
	_, port, _ := net.SplitHostPort(addr)
	h := &Handler{
		hub:   hub,
		token: token,
		ui:    ui,
		hosts: map[string]bool{
			"127.0.0.1:" + port: true,
			"localhost:" + port: true,
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "airlock")
	})
	mux.Handle("GET /api/events", h.browser(http.HandlerFunc(h.events)))
	mux.Handle("GET /api/status", h.browser(http.HandlerFunc(h.status)))
	mux.Handle("POST /api/approve/{id}", h.browser(h.write(http.HandlerFunc(h.approve))))
	mux.Handle("POST /api/simulate", h.browser(h.write(http.HandlerFunc(h.simulate))))
	mux.Handle("POST /api/ingest", h.proxy(http.HandlerFunc(h.ingest)))
	mux.Handle("POST /api/ask", h.proxy(http.HandlerFunc(h.ask)))
	if ui != nil {
		mux.Handle("GET /", h.browser(http.FileServerFS(ui)))
	}
	return mux
}

// browser checks the Host and Origin headers so only the local dashboard gets through.
func (h *Handler) browser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.hosts[r.Host] {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if o := r.Header.Get("Origin"); o != "" {
			u := strings.TrimPrefix(strings.TrimPrefix(o, "http://"), "https://")
			if !h.hosts[u] {
				http.Error(w, "forbidden origin", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// write requires the UI header on POSTs.
func (h *Handler) write(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderUI) != "1" {
			http.Error(w, "missing "+HeaderUI, http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// proxy checks the shared token.
func (h *Handler) proxy(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get(HeaderToken)
		if subtle.ConstantTimeCompare([]byte(got), []byte(h.token)) != 1 {
			http.Error(w, "bad token", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *Handler) events(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	// Subscribe before taking the snapshot, so no event falls between the two.
	frames, cancel := h.hub.Subscribe()
	defer cancel()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")

	snap, _ := json.Marshal(message{Type: "snapshot", Events: h.hub.Snapshot()})
	fmt.Fprintf(w, "data: %s\n\n", snap)
	fl.Flush()

	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case frame, open := <-frames:
			if !open {
				return
			}
			fmt.Fprintf(w, "data: %s\n\n", frame)
			fl.Flush()
		case <-heartbeat.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		}
	}
}

func (h *Handler) status(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, h.hub.Status())
}

type approveBody struct {
	Approve bool `json:"approve"`
}

func (h *Handler) approve(w http.ResponseWriter, r *http.Request) {
	var body approveBody
	if !decode(w, r, &body) {
		return
	}
	id := r.PathValue("id")
	if !h.hub.Decide(id, body.Approve) {
		http.Error(w, "no open prompt with that id", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "approved": body.Approve})
}

type simulateBody struct {
	Scenario string `json:"scenario"`
}

func (h *Handler) simulate(w http.ResponseWriter, r *http.Request) {
	var body simulateBody
	if !decode(w, r, &body) {
		return
	}
	if err := h.hub.Simulate(body.Scenario); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "simulated", "scenario": body.Scenario})
}

// ingestBody is one message from a proxy. Kind is "event", "server_up" or "server_down".
type ingestBody struct {
	Kind   string       `json:"kind"`
	Event  *event.Event `json:"event,omitempty"`
	Server string       `json:"server,omitempty"`
	Rules  []RuleInfo   `json:"rules,omitempty"`
}

func (h *Handler) ingest(w http.ResponseWriter, r *http.Request) {
	var body ingestBody
	if !decode(w, r, &body) {
		return
	}
	switch body.Kind {
	case "event":
		if body.Event == nil {
			http.Error(w, "event missing", http.StatusBadRequest)
			return
		}
		h.hub.Emit(*body.Event)
	case "server_up":
		h.hub.ServerUp(body.Server, body.Rules)
	case "server_down":
		h.hub.ServerDown(body.Server)
	default:
		http.Error(w, "unknown kind", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// askBody is an approval request from a proxy. It blocks until the dashboard answers.
type askBody struct {
	ID        string `json:"id"`
	Server    string `json:"server"`
	Tool      string `json:"tool"`
	Rule      string `json:"rule"`
	Reason    string `json:"reason"`
	Preview   string `json:"preview"`
	TimeoutMs int64  `json:"timeout_ms"`
}

func (h *Handler) ask(w http.ResponseWriter, r *http.Request) {
	var body askBody
	if !decode(w, r, &body) {
		return
	}
	if body.ID == "" || body.TimeoutMs <= 0 {
		http.Error(w, "id and timeout_ms are required", http.StatusBadRequest)
		return
	}
	timeout := time.Duration(body.TimeoutMs) * time.Millisecond
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	ok, err := h.hub.Approve(ctx, policy.Prompt{
		ID: body.ID, Server: body.Server, Tool: body.Tool, Rule: body.Rule,
		Reason: body.Reason, Preview: body.Preview, Timeout: timeout,
	})
	if err != nil {
		// The proxy's dialog path decides; this side only reports that it gave no answer.
		http.Error(w, "no decision: "+err.Error(), http.StatusGatewayTimeout)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"approved": ok})
}

// decode reads a JSON body of at most maxBody bytes. It writes the error reply
// itself and reports false on failure.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
			return false
		}
		http.Error(w, "bad json", http.StatusBadRequest)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
