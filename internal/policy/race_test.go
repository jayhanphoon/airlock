package policy

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jayhanphoon/airlock/internal/event"
)

type fakeApprover struct {
	ok    bool
	err   error
	block bool // wait for ctx instead of answering
}

func (f fakeApprover) Approve(ctx context.Context, _ Prompt) (bool, error) {
	if f.block {
		<-ctx.Done()
		return false, ctx.Err()
	}
	return f.ok, f.err
}

func TestRaceFirstDefinitiveAnswerWins(t *testing.T) {
	r := Race(fakeApprover{block: true}, fakeApprover{ok: true})
	ok, err := r.Approve(context.Background(), Prompt{})
	if !ok || err != nil {
		t.Errorf("ok=%v err=%v, want approval", ok, err)
	}
}

func TestRaceDenialIsDefinitive(t *testing.T) {
	r := Race(fakeApprover{block: true}, fakeApprover{ok: false})
	ok, err := r.Approve(context.Background(), Prompt{})
	if ok || err != nil {
		t.Errorf("ok=%v err=%v, want a clean denial", ok, err)
	}
}

func TestRaceIgnoresFailedApproverWhenAnotherAnswers(t *testing.T) {
	r := Race(fakeApprover{err: errors.New("hub unreachable")}, fakeApprover{ok: true})
	ok, err := r.Approve(context.Background(), Prompt{})
	if !ok || err != nil {
		t.Errorf("ok=%v err=%v, want approval from the working approver", ok, err)
	}
}

func TestRaceAllFailedReturnsError(t *testing.T) {
	r := Race(fakeApprover{err: errors.New("a")}, fakeApprover{err: errors.New("b")})
	ok, err := r.Approve(context.Background(), Prompt{})
	if ok || err == nil {
		t.Errorf("ok=%v err=%v, want denial with error", ok, err)
	}
}

func TestRaceCancelledContextDenies(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	r := Race(fakeApprover{block: true}, fakeApprover{block: true})
	ok, err := r.Approve(ctx, Prompt{})
	if ok || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("ok=%v err=%v, want deadline denial", ok, err)
	}
}

func TestRaceNoApproversDenies(t *testing.T) {
	if ok, err := Race().Approve(context.Background(), Prompt{}); ok || err == nil {
		t.Errorf("ok=%v err=%v, want denial", ok, err)
	}
}

// recordingSink keeps every event for inspection.
type recordingSink struct {
	mu     sync.Mutex
	events []event.Event
}

func (r *recordingSink) Emit(e event.Event) {
	r.mu.Lock()
	r.events = append(r.events, e)
	r.mu.Unlock()
}

func TestGateEmitsAskedThenResolution(t *testing.T) {
	e, err := Compile(Spec{IncludeDefaults: boolPtr(false), Rules: []RuleSpec{
		{Name: "need-ok", Tool: "sudo", Action: "ask"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	sink := &recordingSink{}
	gate := NewGate(e, fakeApprover{ok: true}, time.Second, "srv", sink)
	res := gate(context.Background(), request("1", "tools/call", `{"name":"sudo","arguments":{}}`))
	if !res.Forward {
		t.Fatalf("approved call not forwarded: %+v", res)
	}
	if len(sink.events) != 2 {
		t.Fatalf("events = %d, want 2 (asked, then resolved)", len(sink.events))
	}
	asked, resolved := sink.events[0], sink.events[1]
	if asked.Status != event.Asked || asked.Outcome != "" || asked.ID == "" || asked.Deadline == nil {
		t.Errorf("asked event = %+v", asked)
	}
	if resolved.Status != event.Asked || resolved.Outcome != OutcomeApproved || resolved.ID != asked.ID {
		t.Errorf("resolution = %+v", resolved)
	}
}

func TestGateTimeoutEmitsTimeoutOutcome(t *testing.T) {
	e, _ := Compile(Spec{IncludeDefaults: boolPtr(false), Rules: []RuleSpec{{Name: "r", Tool: "sudo", Action: "ask"}}})
	sink := &recordingSink{}
	gate := NewGate(e, fakeApprover{block: true}, 20*time.Millisecond, "srv", sink)
	res := gate(context.Background(), request("1", "tools/call", `{"name":"sudo","arguments":{}}`))
	if res.Forward || res.Decision == nil || res.Decision.Outcome != OutcomeTimeout {
		t.Errorf("result = %+v", res)
	}
	if last := sink.events[len(sink.events)-1]; last.Outcome != OutcomeTimeout {
		t.Errorf("last event outcome = %q", last.Outcome)
	}
}

func boolPtr(b bool) *bool { return &b }
