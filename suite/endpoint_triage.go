package suite

import (
	"cmp"
	"slices"
	"strings"
)

// Ties preserve chronology and the evidence order. Use the same ranking for
// the text overview and for handoffs when the action budget is limited.
func compareIncidentPriority(a, b endpointSample) int {
	return cmp.Compare(incidentPriority(a), incidentPriority(b))
}

func incidentPriority(s endpointSample) int {
	switch {
	case s.Runtime == "anomaly" || s.Configuration == "anomaly":
		return 0
	case slices.Contains(s.Gaps, "address_reassigned") || slices.ContainsFunc(s.Gaps, func(g string) bool {
		return strings.HasSuffix(g, "endpoint_identity_conflict")
	}):
		return 1
	case s.Comparison != nil && s.Comparison.Status == "changed":
		return 2
	case slices.ContainsFunc(s.Gaps, func(g string) bool { return gapPriority(g) == 0 }):
		return 3
	default:
		return 4
	}
}

func gapPriority(g string) int {
	switch {
	case g == "address_reassigned", g == "runtime_time_skew", strings.Contains(g, "conflict"),
		strings.Contains(g, "ambiguous"), strings.HasSuffix(g, "multiple_associations"), strings.Contains(g, "truncated"):
		return 0
	case strings.HasSuffix(g, "stale_evidence"), strings.HasSuffix(g, "time_unverified"),
		strings.HasSuffix(g, "outside_window"), g == "requested_gateway_unverified":
		return 1
	default:
		return 2
	}
}

func factPriority(f endpointFact) int {
	if !f.Usable {
		return 6
	}
	switch f.fault() {
	case "review_address":
		return 0
	case "review_access_fault":
		return 1
	case "review_radio", "review_configuration":
		return 2
	}
	if f.Step.Basis == "observed" {
		return 3
	}
	if f.Severity == "warn" || f.Severity == "fail" {
		return 4
	}
	return 5
}

func gatewayPriority(g gatewayCandidate) int {
	fail := g.Configuration == "fail" || g.SVI == "fail" || g.VNIState == "fail"
	switch {
	case g.Requested && fail:
		return 0
	case fail:
		return 1
	case g.Requested:
		return 2
	default:
		return 3
	}
}

func rankedFacts(facts []endpointFact) []endpointFact {
	return rankedRows(facts, factPriority)
}

func rankedRows[T any](rows []T, rank func(T) int) []T {
	out := slices.Clone(rows)
	slices.SortStableFunc(out, func(a, b T) int { return cmp.Compare(rank(a), rank(b)) })
	return out
}
