package suite

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"

	"time"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
)

// The reference is a portable read request, not a credential or an attestation.
// Its checksum detects copying errors. All conclusions come from a new authorized
// read. Change the rule revision whenever evidence or decision semantics change.
const (
	endpointRevision = "endpoint-2"
	maxEndpointRef   = 16384
)

type endpointHandoff struct {
	Mode   string `json:"mode"`
	Group  int    `json:"group"`
	Action int    `json:"action"`
}

type endpointVerification struct {
	Mode     string    `json:"mode"`
	AsOf     time.Time `json:"as_of"`
	Status   string    `json:"status"`
	Rules    string    `json:"rules"`
	Expected string    `json:"expected_digest"`
	Actual   string    `json:"actual_digest,omitempty"`
}

type endpointTicket struct {
	Environment string    `json:"env"`
	Query       input     `json:"q"`
	Mode        string    `json:"mode"`
	AsOf        time.Time `json:"at"`
	Rules       string    `json:"rules"`
	Pins        []string  `json:"pins"`
	// Window selection gaps cannot be rediscovered from a single batch.
	Selection []string `json:"limits,omitempty"`
	// A historical change is relative to the original current view.
	Peer     []string `json:"peer,omitempty"`
	Expected string   `json:"digest"`
}

func endpointRules(t diagnosisTiming, runtime time.Duration) string {
	return fmt.Sprintf("%s/%s/%s/%s", endpointRevision, t.runtimeTTL, runtime, t.configTTL)
}

func endpointDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func endpointProof(sample, peer *endpointSample) string {
	// Hash the normalized domain projection, including clocks, observation IDs,
	// gaps and all three conclusions. Exclude caller and envelope timestamps.
	b, err := json.Marshal([2]*endpointSample{sample, peer})
	if err != nil {
		return ""
	}
	return endpointDigest(b)
}

func (r *endpointTicket) encode() string {
	raw, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	return "ep1." + base64.RawURLEncoding.EncodeToString(raw) + "." + endpointDigest(raw)
}

func invalidRecheck() error {
	return ncli.WithIssue(fmt.Errorf("%w: 复验引用无效或不匹配，请保留原目标、环境和完整引用，不要附加其他筛选条件", ncli.ErrUsage), "recheck", "invalid_value")
}

var endpointInput = operator.InputValidator(endpointSchema())

func validSelectionGap(gap string) bool {
	if gap == "window_truncated" {
		return true
	}
	module, code, ok := strings.Cut(gap, ".")
	return ok && slices.Contains(diagnosisDomains("endpoint"), module) &&
		(code == "window_truncated" || code == "ambiguous_window_match" || code == "no_live_observation")
}

func (r *endpointTicket) valid(now time.Time) bool {
	if r.Query == nil || r.Environment == "" || r.AsOf.IsZero() || r.AsOf.After(now) || r.Rules == "" ||
		len(r.Pins) == 0 || len(r.Selection) > 8 || len(r.Expected) != 43 {
		return false
	}
	if _, err := base64.RawURLEncoding.Strict().DecodeString(r.Expected); err != nil {
		return false
	}
	if r.Mode == "current" {
		return len(r.Selection) == 0 && len(r.Peer) == 0
	}
	if r.Mode != "incident" || property(r.Query, "from") == "" {
		return false
	}
	for _, gap := range r.Selection {
		if !validSelectionGap(gap) {
			return false
		}
	}
	_, err := collectionPins(r.Peer, diagnosisDomains("endpoint"))
	return err == nil
}

func parseEndpointTicket(in input, now time.Time) (endpointQuery, error) {
	var r endpointTicket
	var zero endpointQuery
	for key := range in {
		if key != "target" && key != "environment" && key != "recheck" {
			return zero, invalidRecheck()
		}
	}
	ref := property(in, "recheck")
	if len(ref) > maxEndpointRef {
		return zero, invalidRecheck()
	}
	version, tail, _ := strings.Cut(ref, ".")
	data, checksum, _ := strings.Cut(tail, ".")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(data)
	// The canonical round trip rejects extra fields and duplicate keys.
	if version != "ep1" || err != nil || checksum != endpointDigest(raw) || json.Unmarshal(raw, &r) != nil ||
		r.encode() != ref || !r.valid(now) {
		return zero, invalidRecheck()
	}
	if env := property(in, "environment"); env != "" && env != r.Environment {
		return zero, invalidRecheck()
	}
	if _, ok := r.Query["environment"]; ok {
		return zero, invalidRecheck()
	}
	if _, ok := r.Query["recheck"]; ok {
		return zero, invalidRecheck()
	}
	if _, ok := r.Query["collection"]; ok {
		return zero, invalidRecheck()
	}
	request := maps.Clone(r.Query)
	request["environment"] = r.Environment
	if endpointInput(request) != nil {
		return zero, invalidRecheck()
	}
	q, err := parseEndpoint(request, r.AsOf)
	target, targetErr := endpointAddress("target", property(in, "target"))
	if err != nil || targetErr != nil || q.Source != target {
		return zero, invalidRecheck()
	}
	q.Pins, err = collectionPins(r.Pins, diagnosisDomains("endpoint"))
	if err != nil {
		return zero, invalidRecheck()
	}
	// Resolve the caller's environment exactly as for a normal query. Do not
	// let an embedded environment redirect a managed or unqualified request.
	q.environment = property(in, "environment")
	q.recheck = &r
	return q, nil
}

func endpointPins(s *endpointSample) []string {
	if s == nil {
		return nil
	}
	pins := make([]string, 0, len(s.Collections))
	for _, ref := range s.Collections {
		pins = append(pins, ref.Module+"="+ref.ID)
	}
	return pins
}

func (q endpointQuery) handoffs(t *taskResult, r *endpointReport, groups []endpointGroup, timing diagnosisTiming, runtime time.Duration) {
	if q.original == nil {
		return
	}
	query := maps.Clone(q.original)
	delete(query, "environment")
	delete(query, "collection")
	query["target"] = q.Source
	ticket := endpointTicket{Query: query, Environment: q.environment, AsOf: timing.asOf, Rules: endpointRules(timing, runtime)}
	// Keep indices stable across managed and local actions. Put handoffs
	// before optional local port investigations.

	op := endpointOperation()
	add := func(mode string, index int, s, peer *endpointSample, limits []string) {
		if len(s.Collections) == 0 {
			return
		}
		ticket.Mode, ticket.Pins, ticket.Peer, ticket.Selection = mode, endpointPins(s), endpointPins(peer), limits
		ticket.Expected = endpointProof(s, peer)
		ref := ticket.encode()
		if ref == "" || len(ref) > maxEndpointRef || ticket.Expected == "" {
			t.gap("recheck_unavailable")
			return
		}
		action := len(t.next)
		t.addAction(op, input{"target": q.Source, "environment": q.environment, "recheck": ref})
		if len(t.next) > action {
			r.Handoffs = append(r.Handoffs, endpointHandoff{mode, index, action})
		} else {
			t.gap("recheck_unavailable")
		}
	}
	indices := make([]int, len(r.Incident))
	for i := range indices {
		indices[i] = i
	}
	slices.SortStableFunc(indices, func(i, j int) int { return compareIncidentPriority(r.Incident[i], r.Incident[j]) })
	for _, i := range indices {
		add("incident", i, &r.Incident[i], r.Current, groups[i].gaps)
	}
	add("current", 0, r.Current, nil, nil)
}

// An empty peer set records the absence of a view. Never pass it to
// selectCollections, where an empty pin set means automatic selection.
func (q endpointQuery) frozenSample(ctx context.Context, path string, t *taskResult, clock endpointClock, pins []string, limits []string) (endpointSample, bool, error) {
	refs := map[string]store.Run{}
	var err error
	q.Pins, err = collectionPins(pins, diagnosisDomains("endpoint"))
	if err != nil {
		return endpointSample{}, false, invalidRecheck()
	}
	if len(q.Pins) > 0 {
		refs, err = selectByDomain(ctx, path, diagnosisDomains("endpoint"), q.domainRequest)
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, store.ErrReplayUnavailable) {
			refs = map[string]store.Run{}
		} else if err != nil {
			return endpointSample{}, false, err
		}
	}
	s, err := q.sample(ctx, path, t, endpointGroup{refs: refs, gaps: limits}, clock.diagnosisTiming, clock.runtime, clock.mode)
	return s, len(refs) == len(q.Pins), err
}

func (q endpointQuery) recheckEndpoint(ctx context.Context, path string, t *taskResult, r endpointReport, timing diagnosisTiming, runtime time.Duration) (endpointReport, error) {
	ref := q.recheck
	v := &endpointVerification{Mode: ref.Mode, AsOf: ref.AsOf, Rules: endpointRules(timing, runtime), Expected: ref.Expected}
	r.Verification = v
	timing.asOf = ref.AsOf
	clock := endpointClock{timing, runtime, ref.Mode, q.from, q.until}
	frozen := newOutcome("diagnose.endpoint")
	frozen.generated = ref.AsOf
	s, complete, err := q.frozenSample(ctx, path, frozen, clock, ref.Pins, ref.Selection)
	if err != nil {
		return r, err
	}
	var peer *endpointSample
	if ref.Mode == "incident" {
		clock.mode = "current"
		current, ok, err := q.frozenSample(ctx, path, frozen, clock, ref.Peer, nil)
		if err != nil {
			return r, err
		}
		peer = &current
		complete = complete && ok
		pair := endpointReport{Incident: []endpointSample{s}, Current: peer}
		pair.checkReassignment(frozen)
		s = pair.Incident[0]
	}
	v.Actual = endpointProof(&s, peer)
	switch {
	case !complete:
		v.Status = "unavailable"
	case ref.Rules != v.Rules:
		v.Status = "rules_changed"
	case v.Actual != v.Expected:
		v.Status = "changed"
	default:
		v.Status = "matched"
	}
	t.issues, t.evidence = frozen.issues, frozen.evidence
	t.status = "needs_review"
	switch {
	case v.Status != "matched":
		t.status = "partial"
		code := "recheck_" + v.Status
		t.gap(code)
		s.gap(code)
		s.Next = "clarify_scope"
		s.External = nil
	case s.Runtime == "anomaly" || s.Configuration == "anomaly":
		t.status = "findings"
	case len(t.issues) > 0:
		t.status = "partial"
	}
	r.Replay = &s
	return r, ctx.Err()
}
