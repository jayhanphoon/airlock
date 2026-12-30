package policy

import (
	"context"
	"errors"
)

// Race asks every approver at once and returns the first definitive answer.
// A definitive answer is an approval or a denial with no error. An approver
// that fails (for example the dashboard is not reachable) is ignored, so the
// others still get to answer. If every approver fails, Race returns an error.
// When a definitive answer arrives, the remaining approvers are cancelled, so
// their dialogs close.
//
// Race with no approvers denies, which is the safe default.
func Race(approvers ...Approver) Approver {
	return raceApprover(approvers)
}

type raceApprover []Approver

type raceResult struct {
	ok  bool
	err error
}

// Approve implements Approver.
func (r raceApprover) Approve(ctx context.Context, p Prompt) (bool, error) {
	if len(r) == 0 {
		return false, errors.New("no approver configured")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	results := make(chan raceResult, len(r)) // buffered: losers never block
	for _, a := range r {
		go func(a Approver) {
			ok, err := a.Approve(ctx, p)
			results <- raceResult{ok, err}
		}(a)
	}

	var errs []error
	for range r {
		select {
		case res := <-results:
			if res.err == nil {
				return res.ok, nil
			}
			errs = append(errs, res.err)
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	return false, errors.Join(errs...)
}
