package netops

import (
	"context"
	"errors"

	"github.com/gatework/netops/operator"
)

// scopedVerification reconstructs the readback from reviewed participants.
// Historical attempts may include the whole inventory, artifact paths,
// previous observations and batch totals that predate token scoping.
func (p reviewedPlan) scopedVerification(ctx context.Context, a attemptSummary) (reviewedPlan, attemptSummary, error) {
	allow := operator.DeviceAuthorization(ctx)
	if allow == nil {
		return p, a, nil
	}
	p.Targets = p.participants()
	idx := make(map[string]int, len(p.Targets))
	result := attemptSummary{ID: a.ID, Plan: a.Plan, State: a.State,
		runResult: runResult{Operation: "change.verify", Success: a.State == "completed" && a.Success, Targets: make([]target, len(p.Targets))}}
	for i, row := range p.Targets {
		if !allow("netops", row.Device) {
			return p, attemptSummary{}, operator.ErrDenied
		}
		if _, duplicate := idx[row.Device.ID]; duplicate {
			return p, attemptSummary{}, errors.New("netops: ambiguous receipt target")
		}
		idx[row.Device.ID] = i
		result.Targets[i] = target{Device: row.Device, Status: "not_started"}
	}
	for _, row := range a.Targets {
		i, want := idx[row.Device.ID]
		if !want {
			continue
		}
		if i < 0 || !matchesDevice(row.Device, p.Targets[i].Device) {
			return p, attemptSummary{}, errors.New("netops: receipt target identity changed")
		}
		result.Targets[i].Status = readbackStatus(row.Status)
		idx[row.Device.ID] = -1
	}
	return p, result, nil
}

// Only native status codes may cross the scoped readback boundary.
func readbackStatus(status string) string {
	switch status {
	case "succeeded", "failed", "uncertain", "skipped", "no_change", "unverified", "unsupported", "ready":
		return status
	default:
		return "not_started"
	}
}
