package suite

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele"
	telemetry "github.com/gatework/swtele/operator"
)

// Endpoint reports are read-only. A replay and a current judgement must never
// share a clock or pick replacement collections for a missing source.
type endpointReport struct {
	Verification *endpointVerification `json:"verification,omitempty"`
	Handoffs     []endpointHandoff     `json:"handoffs,omitempty"`
	Environment  string                `json:"environment"`
	Target       string                `json:"target"`
	Gateway      string                `json:"requested_gateway,omitempty"`
	From         time.Time             `json:"from,omitzero"`
	Until        time.Time             `json:"until,omitzero"`
	Incident     []endpointSample      `json:"incident,omitempty"`
	Current      *endpointSample       `json:"current,omitempty"`
	Replay       *endpointSample       `json:"replay,omitempty"`
}

type endpointSample struct {
	FabricLearning []fabricLearning    `json:"fabric_learning,omitempty"`
	Collections    []store.Run         `json:"collections"`
	Observations   []endpointFact      `json:"observations"`
	Gateways       []gatewayCandidate  `json:"gateway_candidates"`
	Gaps           []string            `json:"gaps"`
	Configuration  string              `json:"configuration"`
	Runtime        string              `json:"runtime"`
	Service        string              `json:"service"`
	Next           string              `json:"next_step"`
	External       *endpointPort       `json:"external_port,omitempty"`
	Comparison     *endpointComparison `json:"comparison,omitempty"`
}

type endpointPort struct {
	Device string `json:"device"`
	Port   string `json:"port"`
}

type endpointFact struct {
	Step     DiagnosticStep `json:"step"`
	First    time.Time      `json:"observed_from,omitzero"`
	Last     time.Time      `json:"observed_until,omitzero"`
	Usable   bool           `json:"usable"`
	Severity string         `json:"severity,omitempty"`
}

type endpointGroup struct {
	refs map[string]store.Run
	gaps []string
}

// --region names a Fabric area. An access site's name can be different.
// Keep explicit device constraints, VLAN and VRF in all three time views.
func (q endpointQuery) accessRequest() pathRequest {
	r := q.pathRequest
	r.SrcScope.Region = ""
	return r
}

func (q endpointQuery) domainRequest(module string) pathRequest {
	if module == "fabric" {
		return q.pathRequest
	}
	return q.accessRequest()
}

func (q endpointQuery) history(ctx context.Context, path string) ([]endpointGroup, error) {
	var runs []store.ObservedRun
	var gaps []string
	err := store.Read(ctx, path, func(db *sql.DB) error {
		for _, module := range diagnosisDomains("endpoint") {
			request := q.domainRequest(module)
			selected, more, err := store.SelectRuns(ctx, db, module, request.regionalSelector(), q.from, q.until, 12)
			if err != nil {
				return err
			}
			if more {
				gaps = append(gaps, module+".window_truncated")
			}
			runs = append(runs, selected...)
		}
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, store.ErrReplayUnavailable) {
		return nil, err
	}
	if err != nil {
		runs = nil
		gaps = append(gaps, "private_evidence_unavailable")
	}
	groups := groupEndpointRuns(runs)
	if len(groups) == 0 {
		groups = []endpointGroup{{gaps: []string{"no_incident_evidence"}}}
	}
	if len(groups) > 12 {
		groups = groups[:12]
		gaps = append(gaps, "window_truncated")
	}
	groups[0].gaps = append(groups[0].gaps, gaps...)
	return groups, nil
}

// Compare both sides of the clock before consuming any batch. A later batch
// must not take a peer whose closest observation is earlier.
func nearestEndpointRuns(r store.ObservedRun, runs []store.ObservedRun) (map[string]string, bool) {
	nearest := map[string]string{}
	for _, module := range diagnosisDomains("endpoint") {
		if module == r.Module {
			continue
		}
		best, tied := joinWindow+time.Nanosecond, false
		for _, peer := range runs {
			if peer.Module != module || !contemporaneous(r.ObservedAt, peer.ObservedAt) {
				continue
			}
			delta := r.ObservedAt.Sub(peer.ObservedAt).Abs()
			switch {
			case delta < best:
				nearest[module], best, tied = peer.ID, delta, false
			case delta == best:
				tied = true
			}
		}
		if tied {
			return nil, true
		}
	}
	return nearest, false
}

// Require a unique, reciprocal nearest match for every pair in the group.
// Each original command clock is checked again after replay.
func groupEndpointRuns(runs []store.ObservedRun) []endpointGroup {
	slices.SortStableFunc(runs, func(a, b store.ObservedRun) int { return b.ObservedAt.Compare(a.ObservedAt) })
	choices := make(map[store.Run]map[string]string, len(runs))
	var groups []endpointGroup
	for _, r := range runs {
		nearest, tied := nearestEndpointRuns(r, runs)
		choices[r.Run] = nearest
		i := slices.IndexFunc(groups, func(g endpointGroup) bool {
			for _, peer := range g.refs {
				if nearest[peer.Module] != peer.ID || choices[peer][r.Module] != r.ID {
					return false
				}
			}
			return true
		})
		if i >= 0 {
			groups[i].refs[r.Module] = r.Run
			continue
		}
		g := endpointGroup{refs: map[string]store.Run{r.Module: r.Run}}
		if tied {
			g.gaps = []string{r.Module + ".ambiguous_window_match"}
		} else if r.ObservedAt.IsZero() {
			g.gaps = []string{r.Module + ".no_live_observation"}
		}
		groups = append(groups, g)
	}
	return groups
}

func (q endpointQuery) diagnose(ctx context.Context, t *taskResult) (endpointReport, error) {
	var r endpointReport
	if operator.DeviceAuthorization(ctx) != nil {
		return r, errors.New("diagnose endpoint: full source access required")
	}
	_, name, path, profile, err := databaseProfile(ctx, q.environment)
	if err != nil {
		return r, err
	}
	if q.recheck != nil && q.recheck.Environment != name {
		return r, invalidRecheck()
	}
	ctx = store.WithPrivateEnvironment(ctx, name)
	q.environment = name
	r = endpointReport{Target: q.Source, Environment: name, Gateway: q.gateway, From: q.from, Until: q.until}
	timing := newDiagnosisTiming(profile, false)
	timing.asOf = t.generated
	runtime := timing.runtimeTTL
	if profile != nil && profile.RuntimeTTL > 0 {
		runtime = profile.RuntimeTTL
	}
	if q.recheck != nil {
		return q.recheckEndpoint(ctx, path, t, r, timing, runtime)
	}
	var groups []endpointGroup
	if !q.from.IsZero() {
		groups, err = q.history(ctx, path)
		if err != nil {
			return r, err
		}
		for _, g := range groups {
			s, err := q.sample(ctx, path, t, g, timing, runtime, "incident")
			if err != nil {
				return r, err
			}
			r.Incident = append(r.Incident, s)
		}
	}
	refs, err := selectByDomain(ctx, path, diagnosisDomains("endpoint"), q.domainRequest)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return r, err
	}
	mode := "current"
	if len(q.Pins) > 0 {
		mode = "replay"
	}
	s, err := q.sample(ctx, path, t, endpointGroup{refs: refs}, timing, runtime, mode)
	if err != nil {
		return r, err
	}
	if mode == "current" {
		r.Current = &s
		r.checkReassignment(t)
		q.handoffs(t, &r, groups, timing, runtime)
	} else {
		r.Replay = &s
	}
	if !isAssistant(ctx) {
		r.suggestPorts(t)
	}
	if t.status == "ok" {
		t.status = "needs_review"
	}
	return r, ctx.Err()
}

func (s *endpointSample) gap(code string) {
	if !slices.Contains(s.Gaps, code) {
		s.Gaps = append(s.Gaps, code)
	}
}

type endpointClock struct {
	diagnosisTiming
	runtime     time.Duration
	mode        string
	from, until time.Time
}

func (c endpointClock) issue(module string, first, last time.Time) string {
	switch {
	case first.IsZero() || last.Before(first) || last.After(c.asOf):
		return "time_unverified"
	case c.mode == "incident" && (first.Before(c.from) || !last.Before(c.until)):
		return "outside_window"
	case c.mode == "current" && module == "fabric" && c.runtime > 0:
		if c.asOf.Sub(first) > c.runtime {
			return "stale_evidence"
		}
	case c.mode == "current" && c.stale(module, first):
		return "stale_evidence"
	}
	return ""
}

func (q endpointQuery) sample(ctx context.Context, path string, t *taskResult, g endpointGroup, timing diagnosisTiming, runtime time.Duration, mode string) (endpointSample, error) {
	local := newOutcome("diagnose.endpoint")
	local.generated = t.generated
	s, err := q.readSample(ctx, path, local, g, endpointClock{timing, runtime, mode, q.from, q.until})
	if err != nil {
		return s, err
	}
	// Per-view limits must not depend on how many older or newer groups
	// shared the envelope. Merge bounded diagnostics only after evaluation.
	for _, id := range local.evidence {
		t.addEvidence(id)
	}
	for _, issue := range local.issues {
		if len(t.issues) >= 64 {
			t.gap("issues_truncated")
			break
		}
		t.gapAt(property(issue, "code"), property(issue, "collection_id"), property(issue, "device_key"))
	}
	if local.status == "findings" {
		t.status = "findings"
	}
	return s, nil
}

func (q endpointQuery) readSample(ctx context.Context, path string, t *taskResult, g endpointGroup, clock endpointClock) (endpointSample, error) {
	s := endpointSample{Configuration: "unknown", Runtime: "unknown", Service: "not_verified", Collections: []store.Run{}, Observations: []endpointFact{}, Gateways: []gatewayCandidate{}, Gaps: append([]string{}, g.gaps...)}
	q.bindCollections(&s, t, g, clock.mode)
	d := endpointAccess{Environment: q.environment, Target: q.Source, Status: "ok", labels: q.labels}
	l, err := d.inspectAccess(ctx, path, q.accessRequest(), g.refs, clock.configTTL)
	if err != nil {
		return s, err
	}
	q.accessFacts(&s, t, l, d, clock)
	s.checkIdentity()
	s.validateDependencies()
	if clock.mode == "incident" {
		s.Observations = slices.DeleteFunc(s.Observations, func(f endpointFact) bool { return !f.Usable })
	}
	if err := q.gateways(ctx, path, t, &s, l, g.refs["fabric"], clock); err != nil {
		return s, err
	}
	s.conclude()
	// Bound the AI result without treating omitted rows as success.
	if len(s.Observations) > 48 {
		s.Observations = rankedFacts(s.Observations)[:48]
		s.gap("observations_truncated")
	}

	s.bindPort(l)
	for _, code := range s.Gaps {
		if code == "client_default_route_unverified" {
			continue
		}
		mod, _, _ := strings.Cut(code, ".")
		if len(t.issues) < 64 {
			t.gapAt(code, g.refs[mod].ID, "")
		} else {
			t.gap("issues_truncated")
		}
	}
	if s.Configuration == "anomaly" || s.Runtime == "anomaly" {
		t.status = "findings"
	}
	return s, ctx.Err()
}

func (q endpointQuery) bindCollections(s *endpointSample, t *taskResult, g endpointGroup, mode string) {
	for _, module := range diagnosisDomains("endpoint") {
		ref, ok := g.refs[module]
		if !ok {
			if mode != "replay" || q.Pins[module] != "" {
				s.gap(module + ".collection_unavailable")
				t.gapAt(module+".collection_unavailable", q.Pins[module], "")
			}
			continue
		}
		s.Collections = append(s.Collections, ref)
		t.addEvidence(ref.ID)
		if ref.Finished.IsZero() {
			s.gap(module + ".incomplete_collection")
		} else if ref.Finished.After(t.generated) {
			s.gap(module + ".time_unverified")
		}
	}
}

// A score computed with radio data also depends on the serving AP table.
// Its receipt must lie in the same incident window as the client receipt.
func (d *endpointAccess) radioWindow(station DiagnosticStep) (time.Time, time.Time) {
	for _, ap := range d.Steps {
		if ap.Kind != "ap_identity" || ap.Basis != "observed" || ap.DeviceKey != station.DeviceKey || ap.Collection != station.Collection {
			continue
		}
		if ap.ObservedAt.Before(station.ObservedAt) {
			return ap.ObservedAt, station.ObservedAt
		}
		return station.ObservedAt, ap.ObservedAt
	}
	return time.Time{}, station.ObservedAt
}

func (q endpointQuery) accessFacts(s *endpointSample, t *taskResult, l telemetry.CollectionLocation, d endpointAccess, clock endpointClock) {
	for _, gap := range d.Gaps {
		if gap != "wireless.vlan_conflict" {
			s.gap(gap)
		}
	}
	members := make(map[string]telemetry.PathMember, len(l.Members))
	for _, m := range l.Members {
		members[m.DeviceKey] = m
	}
	for _, issue := range l.Issues {
		if len(t.issues) >= 48 {
			s.gap("issues_truncated")
			break
		}
		t.gapAt("swtele."+issue.Code, l.CollectionID, issue.DeviceKey)
	}
	for i, step := range d.Steps {
		f := endpointFact{Step: step, First: step.ObservedAt, Last: step.ObservedAt}
		if finding, ok := d.wireless[i]; ok {
			f.Severity = finding.level.String()
			if finding.usesRadio {
				f.First, f.Last = d.radioWindow(step)
			}
		}
		if m, ok := members[step.DeviceKey]; step.Module == "swtele" && ok {
			f.First, f.Last = m.FirstObservedAt, m.ObservedAt
			for _, id := range m.Evidence {
				t.addEvidence(id)
			}
		}
		if code := clock.issue(step.Module, f.First, f.Last); code != "" {
			s.gap(step.Module + "." + code)
			if len(t.issues) < 48 {
				t.gapAt(step.Module+"."+code, step.Collection, step.DeviceKey)
			}
		} else if code := clock.issue(step.Module, step.ObservedAt, step.ObservedAt); code != "" {
			s.gap(step.Module + "." + code)
		} else if q.SrcScope.VLAN != 0 && step.VLAN != 0 && step.VLAN != q.SrcScope.VLAN {
			s.gap(step.Module + ".vlan_scope_conflict")
		} else {
			f.Usable = true
		}

		t.addEvidence(step.ObservationID)
		s.Observations = append(s.Observations, f)
	}
}

func (s *endpointSample) bindPort(l telemetry.CollectionLocation) {
	p, unique := l.Location.Attachment()
	if !unique || l.AccessDeviceID == "" || !s.canFollow() {
		return
	}
	for _, f := range s.Observations {
		if f.Usable && f.Step.Kind == "access" && f.Step.Basis == "observed" && p.Interface == f.Step.Interface {
			s.External = &endpointPort{Device: l.AccessDeviceID, Port: p.Interface}
			return
		}
	}
}

// Defer follow-ups until address reassignment and other cross-view conflicts
// have been evaluated. Never suggest a different station's port.
func (r *endpointReport) suggestPorts(t *taskResult) {
	add := func(s *endpointSample) {
		if s == nil || s.External == nil || len(t.next) >= 16 {
			return
		}
		i := slices.IndexFunc(s.Collections, func(run store.Run) bool { return run.Module == "baseline" })
		if i < 0 {
			return
		}
		for _, f := range s.Observations {
			if f.Usable && f.Step.Kind == "access" && f.Step.Basis == "observed" && s.External.Port == f.Step.Interface {
				t.addAction(portSpec.operation(), input{"environment": r.Environment, "configuration_id": s.Collections[i].ID, "runtime_id": f.Step.Collection, "device_key": f.Step.DeviceKey, "port": f.Step.Interface})
				return
			}
		}
	}
	for i := range r.Incident {
		add(&r.Incident[i])
	}
	add(r.Current)
	add(r.Replay)
}

func (s *endpointSample) checkIdentity() {
	var first, last time.Time
	var mac string
	for _, f := range s.Observations {
		if f.Step.Module == "baseline" || !f.Usable {
			continue
		}
		if f.Step.MAC != "" {
			if mac != "" && mac != f.Step.MAC {
				s.gap("endpoint_identity_conflict")
			}
			mac = f.Step.MAC
		}
		if first.IsZero() || f.First.Before(first) {
			first = f.First
		}
		if last.Before(f.Last) {
			last = f.Last
		}
	}
	if last.Sub(first) > joinWindow {
		s.gap("runtime_time_skew")
	}
}

func (s *endpointSample) canFollow() bool {
	for _, gap := range s.Gaps {
		if gap != "wireless.vlan_conflict" && strings.Contains(gap, "conflict") || strings.Contains(gap, "ambiguous") || strings.Contains(gap, "multiple_associations") || strings.Contains(gap, "truncated") || gap == "runtime_time_skew" || gap == "wireless.controller_forwarding" || gap == "wireless.uplink_unverified" || gap == "wireless.forwarding_mode_unverified" {
			return false
		}
	}
	return true
}

// Only findings supported by the verified station observation may change the
// endpoint verdict. Policy hints and missing evidence retain their source
// severity without becoming an outage. Authorization has its own proof.
func (f endpointFact) fault() string {
	if !f.Usable {
		return ""
	}
	st := f.Step
	switch {
	case st.Module == "baseline" && strings.HasSuffix(st.Code, ".fail"):
		return "review_configuration"
	case st.Basis == "observed" && (st.Code == "vlan_conflict" || st.Code == "down"):
		return "review_access_fault"
	case st.Module == "wireless" && (f.Severity == "warn" || f.Severity == "fail"):
		switch st.Code {
		case "no_ipv4", "link_local", "duplicate_ip":
			return "review_address"
		case "quality":
			return "review_radio"
		}
	}
	return ""
}

func (s *endpointSample) evaluateFacts() (hasObservation bool, lead string) {
	for _, f := range s.Observations {
		if !f.Usable {
			continue
		}
		hasObservation = hasObservation || f.Step.Basis == "observed"
		switch fault := f.fault(); fault {
		case "review_configuration":
			s.Configuration = "anomaly"
		case "":
			if f.Step.Module == "baseline" {
				if s.Configuration == "unknown" {
					s.Configuration = "observed"
				}
			} else if f.Step.Basis == "observed" && s.Runtime == "unknown" {
				s.Runtime = "observed"
			}
		default:
			s.Runtime = "anomaly"
			if lead == "" || fault == "review_address" || lead == "review_radio" {
				lead = fault
			}
		}
	}
	return hasObservation, lead
}

func (s *endpointSample) conclude() {
	hasObservation, lead := s.evaluateFacts()
	if !hasObservation {
		s.gap("no_endpoint_evidence")
	}
	switch {
	case lead != "":
		s.Next = lead
	case s.Runtime == "anomaly":
		s.Next = "review_access_fault"
	case s.Configuration == "anomaly":
		s.Next = "review_configuration"
	case slices.Contains(s.Gaps, "runtime_time_skew"):
		s.Next = "align_runtime_clocks"
	case slices.Contains(s.Gaps, "window_truncated") || slices.Contains(s.Gaps, "no_incident_evidence") || slices.ContainsFunc(s.Gaps, func(g string) bool {
		return strings.HasSuffix(g, ".ambiguous_window_match") || strings.HasSuffix(g, ".window_truncated")
	}):
		s.Next = "check_incident_window"
	case !hasObservation && (len(s.FabricLearning) > 1 || slices.ContainsFunc(s.FabricLearning, func(g fabricLearning) bool {
		return g.Status == "conflict" || g.Status == "ambiguous"
	})):
		s.Next = "clarify_scope"
	case !hasObservation:
		s.Next = "verify_endpoint"
	case slices.Contains(s.Gaps, "wireless.forwarding_mode_unverified") || slices.Contains(s.Gaps, "wireless.controller_forwarding") || slices.Contains(s.Gaps, "wireless.uplink_unverified"):
		s.Next = "verify_forwarding"
	case !s.canFollow():
		s.Next = "clarify_scope"
	case len(s.Gateways) == 0 || slices.Contains(s.Gaps, "client_default_route_unverified"):
		s.Next = "confirm_gateway"
	default:
		s.Next = "verify_service_separately"
	}
}

// inspectSwitch joined the original batches. Recheck the controller's hardware
// proof and station after window, freshness and VLAN filtering.
func (s *endpointSample) verifiedAPLink(link endpointFact, associated map[string]endpointFact) bool {
	if !link.Usable || link.Step.Basis != "observed" || link.Step.AP == "" || len(associated) != 1 {
		return false
	}
	return slices.ContainsFunc(s.Observations, func(f endpointFact) bool {
		if !f.Usable || f.Step.Kind != "ap_identity" || f.Step.Basis != "observed" || f.Step.AP != link.Step.AP {
			return false
		}
		a, ok := associated[f.Step.DeviceKey]
		return ok && a.Step.AP == link.Step.AP && contemporaneous(a.First, a.Last, f.First, f.Last, link.First, link.Last)
	})
}

// Collect trusted dependencies before checking any derived rows. The order
// of a controller's authorization and association rows is not significant.
func (s *endpointSample) dependencies() (map[string]endpointFact, map[string]endpointFact, endpointFact, bool) {
	associated := map[string]endpointFact{}
	attached := map[string]endpointFact{}
	var link, portState endpointFact
	for _, f := range s.Observations {
		if f.Step.Kind == "ap_uplink" {
			link = f
		}
		if !f.Usable || f.Step.Basis != "observed" {
			continue
		}
		switch f.Step.Kind {
		case "port_state":
			portState = f
		case "association":
			associated[f.Step.DeviceKey] = f
		case "access":
			attached[f.Step.DeviceKey] = f
		}
	}
	ap := s.verifiedAPLink(link, associated)
	if link.Step.Kind != "" && !ap {
		delete(attached, link.Step.DeviceKey)
		s.gap("wireless.uplink_unverified")
	}
	return associated, attached, portState, ap
}

// Derived observations cannot outlive the evidence that identifies their
// owner. In particular, a retained authorization row is not an association.
func (s *endpointSample) validateDependencies() {
	associated, attached, portState, ap := s.dependencies()
	for i, f := range s.Observations {
		if !f.Usable {
			continue
		}
		step := f.Step
		a, assoc := associated[step.DeviceKey]
		port, edge := attached[step.DeviceKey]
		ok := true
		if f.Severity != "" {
			ok = len(associated) == 1 && assoc && a.Step.MAC != "" && step.ObservationID != "" &&
				a.Step.Collection == step.Collection && a.Step.ObservationID == step.ObservationID &&
				a.Step.ObservedAt.Equal(step.ObservedAt) && contemporaneous(a.First, a.Last, f.First, f.Last)
		}
		switch step.Kind {
		case "access":
			ok = edge && step.Basis == "observed"
		case "authorization", "ap_identity":
			ok = assoc && a.Step.AP == step.AP && contemporaneous(a.First, a.Last, f.First, f.Last)
		case "device_policy":
			// A verified controller rule belongs to the unique association
			// even if no AP uplink can be proved. A switch rule still
			// requires the complete access chain.
			if step.Interface == "" {
				ok = assoc && len(associated) == 1 && step.DeviceKey != "" && a.Step.MAC != "" &&
					step.ObservationID != "" && a.Step.ObservationID != "" && !slices.ContainsFunc(s.Gaps, conflictingStation)
			} else {
				ok = edge && port.Step.Interface == step.Interface && s.canFollow()
			}
		case "uplink":
			ok = edge && s.canFollow()
		case "ap_uplink":
			if step.Code == "ap_physical_only" {
				ok = ap && portState.Usable && portState.Step.DeviceKey == step.DeviceKey && swtele.InterfaceKey(portState.Step.Interface) == swtele.InterfaceKey(step.Interface)
			} else {
				ok = ap && edge && port.Step.Interface == step.Interface
			}
		}
		if !ok {
			s.Observations[i].Usable = false
			s.gap(step.Module + ".dependency_unverified")
		} else if step.Code == "vlan_conflict" {
			s.gap("wireless.vlan_conflict")
		}
	}
}

// An address may identify a different station by the time the operator
// starts a review. Keep both observations without implying recovery.
func (r *endpointReport) checkReassignment(t *taskResult) {
	for i := range r.Incident {
		r.Incident[i].compareCurrent(r.Current, t)
	}
}

func conflictingStation(code string) bool {
	return strings.HasSuffix(code, "endpoint_identity_conflict") ||
		strings.HasSuffix(code, "vlan_scope_conflict") || strings.HasSuffix(code, "ambiguous_window_match") ||
		code == "wireless.multiple_associations"
}
