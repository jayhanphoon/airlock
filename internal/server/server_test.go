package server

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jayhanphoon/airlock/internal/event"
	"github.com/jayhanphoon/airlock/internal/policy"
)

const testAddr = "127.0.0.1:7432"
const testToken = "test-token"

func newTestServer(t *testing.T) (*Hub, *httptest.Server) {
	t.Helper()
	hub := NewHub(nil)
	ui := fstest.MapFS{"index.html": {Data: []byte("<html>dash</html>")}}
	h := NewHandler(hub, testAddr, testToken, ui)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return hub, srv
}

// browserReq builds a request the way the dashboard sends it: loopback Host and,
// for POSTs, the UI header.
func browserReq(t *testing.T, method, url, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = testAddr
	req.Header.Set("Content-Type", "application/json")
	if method == http.MethodPost {
		req.Header.Set(HeaderUI, "1")
	}
	return req
}

func do(t *testing.T, req *http.Request) *http.Response {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestEmitUpdatesMetricsAndRecent(t *testing.T) {
	h := NewHub(nil)
	h.Emit(event.Event{Status: event.Allowed, Server: "s", LatencyMs: 10})
	h.Emit(event.Event{Status: event.Allowed, Server: "s", LatencyMs: 20})
	h.Emit(event.Event{Status: event.Blocked, Server: "s"})
	h.Emit(event.Event{Status: event.Redacted, Server: "s", Redacted: 3})

	st := h.Status()
	m := st.Metrics
	if m.Allowed != 2 || m.Blocked != 1 || m.Redacted != 1 || m.RedactedSecrets != 3 {
		t.Errorf("metrics = %+v", m)
	}
	if m.AvgLatencyMs != 15 {
		t.Errorf("avg latency = %v, want 15", m.AvgLatencyMs)
	}
	if got := len(h.Snapshot()); got != 4 {
		t.Errorf("snapshot len = %d, want 4", got)
	}
}

func TestRecentIsBounded(t *testing.T) {
	h := NewHub(nil)
	for i := 0; i < recentLimit+25; i++ {
		h.Emit(event.Event{Status: event.Blocked, Server: "s"})
	}
	if got := len(h.Snapshot()); got != recentLimit {
		t.Errorf("snapshot len = %d, want %d", got, recentLimit)
	}
}

func TestAskedIsPendingUntilResolved(t *testing.T) {
	h := NewHub(nil)
	h.Emit(event.Event{Status: event.Asked, ID: "p1", Server: "s", Tool: "sudo"})
	if got := len(h.Status().Pending); got != 1 {
		t.Fatalf("pending = %d, want 1", got)
	}
	h.Emit(event.Event{Status: event.Asked, ID: "p1", Server: "s", Tool: "sudo", Outcome: "approved"})
	if got := len(h.Status().Pending); got != 0 {
		t.Errorf("pending after resolution = %d, want 0", got)
	}
	if got := h.Status().Metrics.Asked; got != 1 {
		t.Errorf("asked counter = %d, want 1 (resolution must not count again)", got)
	}
}

func TestApproveResolvesWaitingPrompt(t *testing.T) {
	h := NewHub(nil)
	done := make(chan bool, 1)
	go func() {
		ok, err := h.Approve(context.Background(), policy.Prompt{ID: "abc"})
		if err != nil {
			t.Errorf("approve: %v", err)
		}
		done <- ok
	}()
	waitFor(t, func() bool { return h.Decide("abc", true) })
	if !<-done {
		t.Error("approve returned false after an approval")
	}
}

func TestApproveCancelIsDenial(t *testing.T) {
	h := NewHub(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	ok, err := h.Approve(ctx, policy.Prompt{ID: "x"})
	if ok || err == nil {
		t.Errorf("ok=%v err=%v, want a denial with an error", ok, err)
	}
	if h.Decide("x", true) {
		t.Error("a decision was accepted after the prompt ended")
	}
}

func TestApproveRequiresID(t *testing.T) {
	if _, err := NewHub(nil).Approve(context.Background(), policy.Prompt{}); err == nil {
		t.Error("prompt without id accepted")
	}
}

func TestDecideUnknownID(t *testing.T) {
	if NewHub(nil).Decide("nope", true) {
		t.Error("unknown id reported as decided")
	}
}

func TestSimulateScenarios(t *testing.T) {
	h := NewHub(nil)
	if err := h.Simulate(ScenarioEnvLeak); err != nil {
		t.Fatal(err)
	}
	if err := h.Simulate(ScenarioRmRf); err != nil {
		t.Fatal(err)
	}
	evs := h.Snapshot()
	if len(evs) != 2 || evs[0].Status != event.Redacted || evs[1].Status != event.Blocked {
		t.Fatalf("events = %+v", evs)
	}
	for _, e := range evs {
		if !e.Simulated {
			t.Errorf("event not marked simulated: %+v", e)
		}
	}
	if err := h.Simulate("nope"); err == nil {
		t.Error("unknown scenario accepted")
	}
}

func TestSimulatedPromptApproveThenNoDoubleResolve(t *testing.T) {
	h := NewHub(nil)
	if err := h.Simulate(ScenarioSudoPrompt); err != nil {
		t.Fatal(err)
	}
	pending := h.Status().Pending
	if len(pending) != 1 || pending[0].ID == "" {
		t.Fatalf("pending = %+v", pending)
	}
	id := pending[0].ID
	if !h.Decide(id, true) {
		t.Fatal("simulated prompt not resolved by approve")
	}
	if h.Decide(id, false) {
		t.Error("simulated prompt resolved twice")
	}
	if len(h.Status().Pending) != 0 {
		t.Error("prompt still pending after approve")
	}
	evs := h.Snapshot()
	if last := evs[len(evs)-1]; last.Status != event.Allowed || last.Outcome != "approved" {
		t.Errorf("final event = %+v", last)
	}
}

func TestSimulatedPromptTimeoutIsDenial(t *testing.T) {
	h := NewHub(nil)
	if err := h.Simulate(ScenarioSudoPrompt); err != nil {
		t.Fatal(err)
	}
	id := h.Status().Pending[0].ID
	if !h.resolveSim(id, false, "timeout") {
		t.Fatal("timeout did not resolve the prompt")
	}
	evs := h.Snapshot()
	if last := evs[len(evs)-1]; last.Status != event.Blocked || last.Outcome != "timeout" {
		t.Errorf("final event = %+v", last)
	}
}

func TestSubscribeReceivesFramesAndCancelCloses(t *testing.T) {
	h := NewHub(nil)
	ch, cancel := h.Subscribe()
	h.Emit(event.Event{Status: event.Blocked, Server: "s"})
	frame := <-ch
	var m struct {
		Type  string `json:"type"`
		Event struct {
			Status string `json:"status"`
		} `json:"event"`
	}
	if err := json.Unmarshal(frame, &m); err != nil || m.Type != "event" || m.Event.Status != "BLOCKED" {
		t.Fatalf("frame = %s (err %v)", frame, err)
	}
	cancel()
	if _, open := <-ch; open {
		t.Error("channel still open after cancel")
	}
}

func TestBrowserEndpointsRejectForeignHostAndOrigin(t *testing.T) {
	_, srv := newTestServer(t)
	cases := map[string]func(*http.Request){
		"foreign host":   func(r *http.Request) { r.Host = "evil.example:7432" },
		"foreign origin": func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") },
	}
	for name, mut := range cases {
		req := browserReq(t, http.MethodGet, srv.URL+"/api/status", "")
		mut(req)
		if resp := do(t, req); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", name, resp.StatusCode)
		}
	}
}

func TestBrowserPostRequiresUIHeader(t *testing.T) {
	_, srv := newTestServer(t)
	req := browserReq(t, http.MethodPost, srv.URL+"/api/simulate", "")
	req.Header.Del(HeaderUI)
	if resp := do(t, req); resp.StatusCode != http.StatusForbidden {
		t.Errorf("status %d without UI header, want 403", resp.StatusCode)
	}
}

func TestProxyEndpointsRequireToken(t *testing.T) {
	_, srv := newTestServer(t)
	post := func(token string) int {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/ingest", strings.NewReader(`{"kind":"server_up","server":"x"}`))
		req.Host = testAddr
		if token != "" {
			req.Header.Set(HeaderToken, token)
		}
		return do(t, req).StatusCode
	}
	if got := post(""); got != http.StatusUnauthorized {
		t.Errorf("no token: status %d, want 401", got)
	}
	if got := post("wrong"); got != http.StatusUnauthorized {
		t.Errorf("wrong token: status %d, want 401", got)
	}
}

func TestIngestThenStatusShowsServer(t *testing.T) {
	hub, srv := newTestServer(t)
	body := `{"kind":"server_up","server":"github","rules":[{"name":"r","action":"ask"}]}`
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/ingest", strings.NewReader(body))
	req.Host = testAddr
	req.Header.Set(HeaderToken, testToken)
	if resp := do(t, req); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("ingest status %d", resp.StatusCode)
	}
	st := hub.Status()
	if len(st.Servers) != 1 || st.Servers[0].Name != "github" || len(st.Servers[0].Rules) != 1 {
		t.Errorf("servers = %+v", st.Servers)
	}
}

func TestIngestRejectsUnknownFields(t *testing.T) {
	_, srv := newTestServer(t)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/ingest", strings.NewReader(`{"kind":"event","bogus":1}`))
	req.Host = testAddr
	req.Header.Set(HeaderToken, testToken)
	if resp := do(t, req); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status %d, want 400", resp.StatusCode)
	}
}

func TestAskOverHTTPResolvedByBrowserApprove(t *testing.T) {
	hub, srv := newTestServer(t)
	result := make(chan string, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/ask",
			strings.NewReader(`{"id":"fixed-id","tool":"sudo","timeout_ms":5000}`))
		req.Host = testAddr
		req.Header.Set(HeaderToken, testToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			result <- "error: " + err.Error()
			return
		}
		defer resp.Body.Close()
		var out struct {
			Approved bool `json:"approved"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		if out.Approved {
			result <- "approved"
		} else {
			result <- "denied"
		}
	}()

	waitFor(t, func() bool {
		req := browserReq(t, http.MethodPost, srv.URL+"/api/approve/fixed-id", `{"approve":true}`)
		resp := do(t, req)
		return resp.StatusCode == http.StatusOK
	})
	if got := <-result; got != "approved" {
		t.Errorf("remote ask result = %q, want approved", got)
	}
	_ = hub
}

func TestApproveUnknownIDIs404(t *testing.T) {
	_, srv := newTestServer(t)
	req := browserReq(t, http.MethodPost, srv.URL+"/api/approve/none", `{"approve":true}`)
	if resp := do(t, req); resp.StatusCode != http.StatusNotFound {
		t.Errorf("status %d, want 404", resp.StatusCode)
	}
}

func TestSimulateEndpointEmits(t *testing.T) {
	hub, srv := newTestServer(t)
	req := browserReq(t, http.MethodPost, srv.URL+"/api/simulate", `{"scenario":"rm-rf"}`)
	if resp := do(t, req); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if len(hub.Snapshot()) != 1 {
		t.Errorf("simulate emitted %d events, want 1", len(hub.Snapshot()))
	}
	bad := browserReq(t, http.MethodPost, srv.URL+"/api/simulate", `{"scenario":"bogus"}`)
	if resp := do(t, bad); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown scenario status %d, want 400", resp.StatusCode)
	}
}

func TestEventsStreamSendsSnapshotThenLiveEvent(t *testing.T) {
	hub, srv := newTestServer(t)
	hub.Emit(event.Event{Status: event.Blocked, Server: "old"})

	req := browserReq(t, http.MethodGet, srv.URL+"/api/events", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req = req.WithContext(ctx)
	resp := do(t, req)
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("content type %q", ct)
	}
	sc := bufio.NewScanner(resp.Body)
	readData := func() string {
		for sc.Scan() {
			if line := sc.Text(); strings.HasPrefix(line, "data: ") {
				return strings.TrimPrefix(line, "data: ")
			}
		}
		t.Fatalf("stream ended: %v", sc.Err())
		return ""
	}
	if snap := readData(); !strings.Contains(snap, `"type":"snapshot"`) || !strings.Contains(snap, `"old"`) {
		t.Errorf("snapshot = %s", snap)
	}
	hub.Emit(event.Event{Status: event.Allowed, Server: "fresh"})
	if live := readData(); !strings.Contains(live, `"fresh"`) {
		t.Errorf("live frame = %s", live)
	}
}

func TestDashboardIndexServed(t *testing.T) {
	_, srv := newTestServer(t)
	req := browserReq(t, http.MethodGet, srv.URL+"/", "")
	resp := do(t, req)
	buf := make([]byte, 64)
	n, _ := resp.Body.Read(buf)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(buf[:n]), "dash") {
		t.Errorf("status %d body %q", resp.StatusCode, buf[:n])
	}
}

func TestClientEmitsAndAsksThroughHub(t *testing.T) {
	hub, srv := newTestServer(t)
	c := NewClient(srv.URL, testToken)

	c.ServerUp("github", nil)
	c.Emit(event.Event{Status: event.Allowed, Server: "github", Tool: "list"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if len(hub.Snapshot()) != 1 || len(hub.Status().Servers) != 1 {
		t.Errorf("hub got events=%d servers=%d", len(hub.Snapshot()), len(hub.Status().Servers))
	}

	// Ask blocks until the browser decides, so decide from another goroutine.
	c2 := NewClient(srv.URL, testToken)
	defer c2.Close(ctx)
	type res struct {
		ok  bool
		err error
	}
	out := make(chan res, 1)
	go func() {
		ok, err := c2.Approve(ctx, policy.Prompt{ID: "c-1", Tool: "sudo", Timeout: 5 * time.Second})
		out <- res{ok, err}
	}()
	waitFor(t, func() bool {
		return do(t, browserReq(t, http.MethodPost, srv.URL+"/api/approve/c-1", `{"approve":false}`)).StatusCode == http.StatusOK
	})
	r := <-out
	if r.err != nil || r.ok {
		t.Errorf("ask = %v, %v; want a denial with no error", r.ok, r.err)
	}
}

func TestClientWithWrongTokenErrors(t *testing.T) {
	_, srv := newTestServer(t)
	c := NewClient(srv.URL, "wrong")
	defer c.Close(context.Background())
	if _, err := c.Approve(context.Background(), policy.Prompt{ID: "z", Timeout: time.Second}); err == nil {
		t.Error("ask with wrong token did not error")
	}
}

func TestPingRecognisesAirlock(t *testing.T) {
	_, srv := newTestServer(t)
	if err := Ping(context.Background(), srv.URL); err != nil {
		t.Errorf("ping: %v", err)
	}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("something else"))
	}))
	defer other.Close()
	if err := Ping(context.Background(), other.URL); err == nil {
		t.Error("ping accepted a non-airlock server")
	}
}

func TestLoadOrCreateTokenIsPrivateAndStable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "ui.token")
	a, err := LoadOrCreateToken(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 64 {
		t.Errorf("token length %d, want 64", len(a))
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", info.Mode().Perm())
	}
	b, err := LoadOrCreateToken(path)
	if err != nil || a != b {
		t.Errorf("second load = %q, %v; want the same token", b, err)
	}
	if got, err := ReadToken(path); err != nil || got != a {
		t.Errorf("ReadToken = %q, %v", got, err)
	}
}

func TestRulesFromPolicy(t *testing.T) {
	got := RulesFrom([]policy.RuleSpec{
		{Name: "a", Tool: "db_*", Action: "ask", Reason: "why"},
		{Name: "b", ToolRegex: "^x", Action: "block"},
	})
	if got[0].Tool != "db_*" || got[1].Tool != "~^x" || got[1].Action != "block" {
		t.Errorf("rules = %+v", got)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}
