package suite

import (
	"context"
	"time"

	"github.com/gatework/baseline"
	policy "github.com/gatework/baseline/operator"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/swtele"
)

// A pinned observation can describe a symptom. It cannot close a configuration
// finding, establish service availability, or authorize an action.
type portCheck struct {
	batchPair
	Configuration   *policy.InterfaceObservation `json:"configuration,omitempty"`
	Runtime         *portRuntime                 `json:"runtime,omitempty"`
	AdminComparison string                       `json:"admin_comparison"`
	LinkObservation string                       `json:"link_observation"`
	ServiceRecovery string                       `json:"service_recovery"`
	NextStep        string                       `json:"next_step"`
}

func (r *portCheck) conclude(t *taskResult) {
	r.AdminComparison, r.LinkObservation = "unknown", "unknown"
	r.ServiceRecovery, r.NextStep = "not_verified", "review_evidence_gaps"
	if len(t.issues) != 0 {
		r.NextStep = portGapStep(t.issues)
		return
	}
	if r.Configuration == nil || r.Runtime == nil {
		return
	}
	c, s := r.Configuration, r.Runtime
	r.AdminComparison, r.NextStep = "consistent", "verify_service_separately"
	if c.Shutdown != (s.Admin == swtele.StateDown) {
		r.AdminComparison, r.NextStep, t.status = "mismatch", "review_admin_state", "findings"
	}
	switch {
	case s.Admin == swtele.StateDown:
		r.LinkObservation = "administratively_down"
	case s.Oper == swtele.StateDown:
		r.LinkObservation = "link_down"
		if r.AdminComparison == "consistent" {
			r.NextStep = "check_peer_and_port_role"
		}
	default:
		r.LinkObservation = "link_up"
	}
}

func checkPort(ctx context.Context, args input) (input, error) {
	var r portCheck
	t := newOutcome("port.check")
	if err := r.read(ctx, args, swtele.DimInterfaces, t, r.inspect); err != nil {
		return nil, err
	}
	r.conclude(t)
	doc := t.document()
	doc["result"] = r
	return doc, nil
}

func (r *portCheck) inspect(ctx context.Context, req replay.Request, port string, t *taskResult) (time.Time, time.Time, string, error) {
	if req.Ref.Module == "baseline" {
		c, gap, err := policy.InspectInterface(ctx, req, port)
		if err != nil || gap != "" {
			return time.Time{}, time.Time{}, gap, err
		}
		if c.Kind != baseline.InterfacePhysical {
			return time.Time{}, time.Time{}, "unsupported_interface_kind", nil
		}
		r.Configuration = &c
		t.addEvidence(c.ObservationID)
		return c.ObservedAt, c.ObservedAt, "", nil
	}
	sample, gap, err := decodeRuntime(ctx, req, port, swtele.DimInterfaces)
	if err != nil || gap != "" {
		return time.Time{}, time.Time{}, gap, err
	}
	s := sample.runtime
	r.Runtime = s
	for _, id := range s.ObservationIDs {
		t.addEvidence(id)
	}
	return s.FirstObservedAt, s.LastObservedAt, "", nil
}

func portGapStep(issues []input) string {
	for _, issue := range issues {
		code, _ := issue["code"].(string)
		switch code {
		case "observation_time_skew":
			return "align_observations"
		case "baseline.selection_changed", "swtele.selection_changed":
			return "retry_current_selection"
		case "baseline.change_pending", "swtele.change_pending":
			return "wait_for_change_completion"
		}
	}
	if len(issues) == 1 {
		switch issues[0]["code"] {
		case "swtele.member_unavailable", "swtele.stale_evidence", "swtele.independent_observation_required", "swtele.change_invalidated":
			return "select_fresh_runtime_batch"
		case "baseline.member_unavailable", "baseline.stale_evidence", "baseline.independent_observation_required", "baseline.change_invalidated":
			return "select_fresh_configuration_batch"
		case "swtele.access_sessions_unavailable", "swtele.session_unobserved", "swtele.access_sessions_incomplete":
			return "verify_session_evidence"
		case "swtele.sync_state_unobserved", "swtele.ntp_unavailable", "swtele.ntp_incomplete":
			return "verify_sync_evidence"
		case "baseline.ambiguous_interface", "baseline.interface_not_found", "swtele.interface_not_found":
			return "verify_interface_mapping"
		}
	}
	return "review_evidence_gaps"
}
