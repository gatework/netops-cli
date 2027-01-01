package suite

import (
	"context"
	"net/netip"
	"time"

	policy "github.com/gatework/baseline/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/swtele"
)

type clockRuntime struct {
	runtimeWindow
	State    swtele.NTPState `json:"state,omitempty"`
	Stratum  *int            `json:"stratum,omitempty"`
	OffsetMS *float64        `json:"offset_ms,omitempty"`
}

type clockCheck struct {
	batchPair
	Configuration    *policy.ClockObservation `json:"configuration,omitempty"`
	Runtime          *clockRuntime            `json:"runtime,omitempty"`
	SyncObservation  string                   `json:"sync_observation"`
	SourceComparison string                   `json:"source_comparison"`
	ServiceRecovery  string                   `json:"service_recovery"`
	NextStep         string                   `json:"next_step"`
	source           netip.Addr
}

func checkClock(ctx context.Context, args input) (input, error) {
	r := clockCheck{SyncObservation: "unknown", SourceComparison: "unknown", ServiceRecovery: "not_verified"}
	t := newOutcome("clock.check")
	if err := r.read(ctx, args, swtele.DimNTP, t, r.inspect); err != nil {
		return nil, err
	}
	r.conclude(t)
	doc := t.document()
	doc["result"] = r
	return doc, nil
}

func (r *clockCheck) inspect(ctx context.Context, req replay.Request, _ string, t *taskResult) (time.Time, time.Time, string, error) {
	if req.Ref.Module == "baseline" {
		c, gap, err := policy.InspectClock(ctx, req)
		if gap == "" && err == nil {
			r.Configuration = &c
			t.addEvidence(c.ObservationID)
		}
		return c.ObservedAt, c.ObservedAt, gap, err
	}
	sample, gap, err := decodeRuntime(ctx, req, "", swtele.DimNTP)
	if gap != "" || err != nil {
		return time.Time{}, time.Time{}, gap, err
	}
	s, d := sample.runtime, sample.device
	n := d.System.NTP
	r.Runtime = &clockRuntime{runtimeWindow: s.window(t), State: n.State}
	if v, ok := n.Stratum.Get(); ok {
		r.Runtime.Stratum = &v
	}
	if v, ok := n.OffsetMS.Get(); ok {
		r.Runtime.OffsetMS = &v
	}
	// A selected association alone does not establish synchronization.
	if n.State == "" {
		return s.FirstObservedAt, s.LastObservedAt, "sync_state_unobserved", nil
	}
	if n.State == swtele.NTPSynchronized {
		r.source, _ = netip.ParseAddr(n.Reference)
		for _, p := range n.Peers {
			if p.Selected.Or(false) && p.VRF != "" {
				r.source = netip.Addr{}
			}
		}
	}
	return s.FirstObservedAt, s.LastObservedAt, "", nil
}

func (r *clockCheck) conclude(t *taskResult) {
	if len(t.issues) > 0 {
		r.NextStep = portGapStep(t.issues)
		return
	}
	r.SyncObservation = string(r.Runtime.State)
	switch {
	case r.Runtime.State == swtele.NTPUnsynchronized:
		t.status, r.NextStep = "findings", "review_clock_synchronization"
	case r.Configuration.Enabled != (r.Runtime.State != swtele.NTPDisabled):
		t.status, r.NextStep = "findings", "review_ntp_enablement"
	case r.Runtime.State == swtele.NTPDisabled:
		r.NextStep = "review_time_policy"
	default:
		matched, conclusive := r.Configuration.MatchSource(r.source)
		switch {
		case !conclusive:
			t.gapAt("clock.source_unverified", r.RuntimeID, r.DeviceKey)
			r.NextStep = "verify_time_source"
		case matched:
			r.SourceComparison, r.NextStep = "matched", "verify_service_separately"
		default:
			r.SourceComparison, r.NextStep, t.status = "mismatch", "review_time_source", "findings"
		}
	}
}

// InspectClockPair decodes only the two members pinned by Baseline in one
// private read. Baseline owns the registration, time window and change fences.
// Neither interactive results nor an externally supplied verdict are inputs.
func InspectClockPair(ctx context.Context, configuration, runtime replay.Request) (syncState, comparison, gap string, err error) {
	if configuration.Ref.Module != "baseline" || runtime.Ref.Module != "swtele" ||
		configuration.Ref.Environment == "" || configuration.Ref.Environment != runtime.Ref.Environment ||
		configuration.DeviceKey == "" || configuration.DeviceKey != runtime.DeviceKey ||
		configuration.Ref.ID == "" || runtime.Ref.ID == "" || configuration.Ref.ID == runtime.Ref.ID {
		return "", "", "identity_unverified", nil
	}
	r := clockCheck{SourceComparison: "unknown"}
	t := newOutcome("clock.check")
	for _, req := range []replay.Request{configuration, runtime} {
		if reason := inspectionMemberGap(req); reason != "" {
			return "", "", reason, nil
		}
		if _, _, reason, err := r.inspect(ctx, req, "", t); reason != "" || err != nil {
			return "", "", reason, err
		}
	}
	r.conclude(t)
	if len(t.issues) > 0 {
		return r.SyncObservation, r.SourceComparison, "clock_source_unverified", nil
	}
	return r.SyncObservation, r.SourceComparison, "", nil
}
