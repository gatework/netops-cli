package suite

import (
	"context"
	"time"

	"github.com/gatework/baseline"
	policy "github.com/gatework/baseline/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/swtele"
)

type accessRuntime struct {
	runtimeWindow
	swtele.AccessSummary
}

type accessCheck struct {
	batchPair
	Configuration            *policy.AccessObservation `json:"configuration,omitempty"`
	Runtime                  *accessRuntime            `json:"runtime,omitempty"`
	AuthorizationObservation string                    `json:"authorization_observation"`
	MethodComparison         string                    `json:"method_comparison"`
	ServiceRecovery          string                    `json:"service_recovery"`
	NextStep                 string                    `json:"next_step"`
}

func checkAccess(ctx context.Context, args input) (input, error) {
	r := accessCheck{AuthorizationObservation: "unknown", MethodComparison: "unknown", ServiceRecovery: "not_verified"}
	t := newOutcome("access.check")
	if err := r.read(ctx, args, swtele.DimAccessSessions, t, r.inspect); err != nil {
		return nil, err
	}
	r.conclude(t)
	doc := t.document()
	doc["result"] = r
	return doc, nil
}

func (r *accessCheck) inspect(ctx context.Context, req replay.Request, port string, t *taskResult) (time.Time, time.Time, string, error) {
	if req.Ref.Module == "baseline" {
		c, gap, err := policy.InspectAccess(ctx, req, port)
		if gap == "" && err == nil {
			r.Configuration = &c
			t.addEvidence(c.ObservationID)
		}
		return c.ObservedAt, c.ObservedAt, gap, err
	}
	sample, gap, err := decodeRuntime(ctx, req, "", swtele.DimAccessSessions)
	if gap != "" || err != nil {
		return time.Time{}, time.Time{}, gap, err
	}
	s, d := sample.runtime, sample.device
	window := s.window(t)
	a, ok := d.AccessSessions[swtele.InterfaceKey(port)]
	if !ok {
		return s.FirstObservedAt, s.LastObservedAt, "session_unobserved", nil
	}
	r.Runtime = &accessRuntime{window, a}
	return s.FirstObservedAt, s.LastObservedAt, "", nil
}

func (r *accessCheck) conclude(t *taskResult) {
	if len(t.issues) > 0 {
		r.NextStep = portGapStep(t.issues)
		return
	}
	c, a := r.Configuration, r.Runtime
	authorized := a.Dot1XAuthorized+a.MACAuthorized > 0
	switch {
	case a.Failed > 0:
		r.AuthorizationObservation, r.NextStep, t.status = "failed", "review_session_failures", "findings"
		if authorized {
			r.AuthorizationObservation = "mixed"
		}
	case authorized:
		r.AuthorizationObservation, r.NextStep = "authorized", "verify_service_separately"
	default:
		r.NextStep = "verify_authorization"
	}
	if a.Pending > 0 {
		t.gapAt("swtele.authorization_pending", r.RuntimeID, r.DeviceKey)
		if a.Failed == 0 {
			r.AuthorizationObservation, r.NextStep = "unknown", "verify_authorization"
		}
	}
	if !authorized {
		return
	}
	// Compare only methods observed as authorized. No session is required
	// for a configured fallback, and a successful method cannot prove policy.
	r.MethodComparison = "matched"
	dot1x := c.GlobalDot1X && c.Control == baseline.ControlAuto && c.Dot1X
	mac := c.GlobalDot1X && c.Control == baseline.ControlAuto && c.MACAuth
	if c.GlobalMACAuth != nil {
		mac = *c.GlobalMACAuth && c.MACAuth
	}
	if c.Shutdown || (a.Dot1XAuthorized > 0 && !dot1x) || (a.MACAuthorized > 0 && !mac) {
		r.MethodComparison, r.NextStep, t.status = "mismatch", "review_access_policy", "findings"
	}
}
