package suite

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"

	policy "github.com/gatework/baseline/operator"
	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
	telemetry "github.com/gatework/swtele/operator"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/diagnose"
	ac "github.com/gatework/wireless/operator"
)

// DiagnoseRequest selects one endpoint and optional destination. Collection
// pins are module=ID pairs. With any pins, unlisted domains are never read.
type DiagnoseRequest struct {
	SrcScope, DstScope                                 FabricScope
	Environment, Target, To, SourceVRF, DestinationVRF string
	Select, Exclude, Collections                       []string
}

// Diagnosis contains observations, not a claim that a packet traversed a path.
type Diagnosis struct {
	Previews    []CollectionPreview `json:"collection_previews,omitempty"`
	Target      string              `json:"target"`
	To          string              `json:"to,omitempty"`
	Environment string              `json:"environment"`
	Status      string              `json:"status"`
	Collections []store.Run         `json:"collections"`
	Steps       []DiagnosticStep    `json:"steps"`
	Gaps        []string            `json:"gaps"`
	Evidence    []string            `json:"evidence"`
}

// DiagnosticStep carries a reason code and a private-evidence reference,
// never a raw transcript, account name or authentication secret.
type DiagnosticStep struct {
	Module         string    `json:"module"`
	Branch         string    `json:"branch,omitempty"`
	NextHop        string    `json:"next_hop,omitempty"`
	Device         string    `json:"device,omitempty"`
	Subject        string    `json:"subject,omitempty"`
	Collection     string    `json:"collection_id"`
	Kind           string    `json:"kind"`
	Basis          string    `json:"basis"`
	Code           string    `json:"code"`
	DeviceKey      string    `json:"device_key,omitempty"`
	Interface      string    `json:"interface,omitempty"`
	AP             string    `json:"ap,omitempty"`
	MAC            string    `json:"mac,omitempty"`
	VLAN           int       `json:"vlan,omitempty"`
	AuthorizedVLAN int       `json:"authorized_vlan,omitempty"`
	VRF            string    `json:"vrf,omitempty"`
	ObservedAt     time.Time `json:"observed_at,omitzero"`
	ObservationID  string    `json:"observation_id,omitempty"`
}

func diagnosisDomains(to string) []string {
	if to != "" {
		return []string{"wireless", "swtele", "fabric", "baseline"}
	}
	return []string{"wireless", "swtele", "baseline"}
}

func (req DiagnoseRequest) parse() (pathRequest, error) {
	var q pathRequest
	var err error
	q.Source, err = endpointAddress("target", req.Target)
	if err != nil {
		return q, err
	}
	if req.To != "" {
		q.Destination, err = endpointAddress("to", req.To)
		if err != nil {
			return q, err
		}
	} else if req.DestinationVRF != "" {
		return q, fmt.Errorf("%w: --dst-vrf 需要 --to", ncli.ErrUsage)
	}
	if req.To == "" && (req.SrcScope != (FabricScope{}) || req.DstScope != (FabricScope{})) {
		return q, fmt.Errorf("%w: Fabric 路径范围需要 --to", ncli.ErrUsage)
	}
	if err := req.SrcScope.validate(); err != nil {
		return q, err
	}
	if err := req.DstScope.validate(); err != nil {
		return q, err
	}
	q.SrcScope, q.DstScope = req.SrcScope, req.DstScope
	q.SourceVRF, q.DestinationVRF = req.SourceVRF, req.DestinationVRF
	scope, err := parseDeviceScope(input{"select": req.Select, "exclude": req.Exclude})
	if err != nil {
		return q, err
	}
	q.Selector = scope.selector
	q.Pins, err = collectionPins(req.Collections, diagnosisDomains(req.To))
	return q, err
}

// Diagnose resolves each run once. It never opens a device session or writes a cache.
func Diagnose(ctx context.Context, req DiagnoseRequest) (Diagnosis, error) {
	return diagnoseEndpoint(ctx, req, len(req.Collections) > 0)
}

type diagnosisTiming struct {
	asOf                  time.Time
	configTTL, runtimeTTL time.Duration
}

func newDiagnosisTiming(profile *bootstrap.Environment, historical bool) diagnosisTiming {
	t := diagnosisTiming{configTTL: bootstrap.DefaultConfigTTL, runtimeTTL: bootstrap.DefaultFastTTL}
	if profile != nil {
		t.configTTL, t.runtimeTTL = profile.ConfigTTL, profile.RuntimeTTL
		if profile.Paths.Dir != "" {
			t.runtimeTTL = profile.FastAge()
		}
	}
	if !historical {
		t.asOf = time.Now()
	}
	return t
}

func (t diagnosisTiming) stale(module string, at time.Time) bool {
	ttl := t.runtimeTTL
	if module == "baseline" {
		ttl = t.configTTL
	}
	return !t.asOf.IsZero() && !at.IsZero() && t.asOf.Sub(at) > ttl
}

// A pinned replay has no wall-clock age. Missing observation times
// cannot establish temporal correlation even during a replay.
func (t diagnosisTiming) issue(module string, at time.Time) string {
	switch {
	case at.IsZero() || (!t.asOf.IsZero() && at.After(t.asOf)):
		return "time_unverified"
	case t.stale(module, at):
		return "stale_evidence"
	}
	return ""
}

func (t diagnosisTiming) check(d *Diagnosis, module string, at time.Time) {
	if reason := t.issue(module, at); reason != "" {
		d.gap(module + "." + reason)
	}
}

func diagnoseEndpoint(ctx context.Context, req DiagnoseRequest, historical bool) (Diagnosis, error) {
	q, err := req.parse()
	if err != nil {
		return Diagnosis{}, err
	}
	if operator.DeviceAuthorization(ctx) != nil {
		return Diagnosis{}, errors.New("diagnose: full source access required")
	}
	layout, name, path, profile, err := databaseProfile(ctx, req.Environment)
	if err != nil {
		return Diagnosis{}, err
	}
	ctx = store.WithPrivateEnvironment(ctx, name)
	d := Diagnosis{Target: q.Source, To: q.Destination, Environment: name, Status: "ok", Collections: []store.Run{}, Steps: []DiagnosticStep{}, Gaps: []string{}, Evidence: []string{}}
	domains := diagnosisDomains(q.Destination)
	refs, err := selectCollections(ctx, path, q, domains)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Diagnosis{}, err
	}
	if err != nil {
		refs = nil
	}
	timing := newDiagnosisTiming(profile, historical)
	// A refresh pins the acquisitions produced in this request but remains a
	// current diagnosis. Only explicit historical requests bypass the index.
	if _, ok := refs["fabric"]; ok && !historical {
		q.boundaries, err = fabricBoundaries(ctx, layout, name)
		if err != nil {
			return Diagnosis{}, err
		}
	}
	for _, mod := range domains {
		if len(q.Pins) > 0 && q.Pins[mod] == "" {
			continue
		}
		ref, ok := refs[mod]
		if !ok {
			if len(q.sites()) > 0 && len(q.Pins) == 0 {
				d.gap(mod + ".region_collection_unavailable")
			} else {
				d.gap(mod + ".collection_unavailable")
			}
			continue
		}
		d.Collections = append(d.Collections, ref)
		d.addRef(ref.ID)
		if ref.Finished.IsZero() {
			d.gap(mod + ".incomplete_collection")
		} else {
			timing.check(&d, mod, ref.Finished)
		}
	}
	if err := d.inspect(ctx, path, q, refs, timing.configTTL); err != nil {
		return Diagnosis{}, err
	}
	d.validateTimes()
	for _, step := range d.Steps {
		d.addRef(step.ObservationID)
		timing.check(&d, step.Module, step.ObservedAt)
	}
	if len(d.Steps) == 0 {
		d.gap("no_endpoint_evidence")
	}
	if err := ctx.Err(); err != nil {
		return Diagnosis{}, err
	}
	return d, nil
}

// Never turn a sequence of observations of different network states into a single path.
func (d *Diagnosis) validateTimes() {
	batches := map[string]string{}
	bind := func(module, id string) {
		if id == "" {
			return
		}
		if known := batches[module]; known != "" && known != id {
			d.gap(module + ".mixed_collection")
		}
		batches[module] = id
	}
	for _, run := range d.Collections {
		bind(run.Module, run.ID)
	}
	type span struct{ first, last time.Time }
	times := map[string]span{}
	for _, step := range d.Steps {
		bind(step.Module, step.Collection)
		at := step.ObservedAt
		if step.Module == "baseline" || at.IsZero() {
			continue
		}
		w := times[step.Module]
		if w.first.IsZero() || at.Before(w.first) {
			w.first = at
		}
		if w.last.IsZero() || at.After(w.last) {
			w.last = at
		}
		times[step.Module] = w
	}
	for a, x := range times {
		for b, y := range times {
			if a != b && x.last.Sub(y.first) > joinWindow {
				d.gap("runtime_time_skew")
				return
			}
		}
	}
}

func (d *Diagnosis) gap(code string) {
	if !slices.Contains(d.Gaps, code) {
		d.Gaps = append(d.Gaps, code)
	}
	if d.Status == "ok" {
		d.Status = "partial"
	}
}
func (d *Diagnosis) addRef(id string) {
	if id != "" && !slices.Contains(d.Evidence, id) {
		d.Evidence = append(d.Evidence, id)
	}
}

type endpointDevice struct {
	at   time.Time
	port string
}

func (d *Diagnosis) inspect(ctx context.Context, path string, q pathRequest, refs map[string]pathCollection, configTTL time.Duration) error {
	if _, err := d.inspectSources(ctx, path, q, refs, configTTL, nil); err != nil {
		return err
	}
	if q.Destination != "" {
		return d.trace(ctx, path, q, refs)
	}
	return nil
}

// endpointAccess keeps the station assessment attached to its step without
// expanding the legacy Diagnosis wire contract. A code alone is insufficient:
// the same quality code can mean anything from excellent to poor.
type endpointAccess struct {
	Diagnosis
	endpointDetails
}

type endpointDetails struct {
	wireless map[int]endpointFinding
	labels   endpointLabels
}

type endpointFinding struct {
	level     diagnose.Level
	usesRadio bool
}

func (d *endpointAccess) inspectAccess(ctx context.Context, path string, q pathRequest, refs map[string]pathCollection, configTTL time.Duration) (telemetry.CollectionLocation, error) {
	d.wireless = make(map[int]endpointFinding)
	return d.inspectSources(ctx, path, q, refs, configTTL, &d.endpointDetails)
}

func (d *Diagnosis) inspectSources(ctx context.Context, path string, q pathRequest, refs map[string]pathCollection, configTTL time.Duration, details *endpointDetails) (telemetry.CollectionLocation, error) {
	extended := details != nil
	var l telemetry.CollectionLocation
	targets := map[string]endpointDevice{}
	var station ac.StationDiagnosis
	if r, ok := refs["wireless"]; ok {
		result, err := ac.DiagnoseStation(ctx, ac.AssociationRequest{
			DBPath: path, CollectionID: r.ID, Subject: q.Source, Selector: q.regionalSelector(),
		})
		if err != nil {
			return l, err
		}
		station = result
		d.inspectStation(station, targets, details)
		if extended {
			d.inspectAP(station)
			if len(result.Associations.Candidates) == 1 {
				c := result.Associations.Candidates[0]
				if len(c.Stations) == 1 && q.SrcScope.VLAN > 0 && c.Stations[0].VLAN != q.SrcScope.VLAN {
					delete(targets, c.DeviceKey)
					d.gap("wireless.vlan_scope_conflict")
				}
			}
		}
	}
	if ref, ok := refs["swtele"]; ok {
		var err error
		l, err = telemetry.LocateCollection(ctx, telemetry.LocateCollectionRequest{DBPath: path, CollectionID: ref.ID, Target: q.Source, InspectAccess: extended, VLAN: q.SrcScope.VLAN, VRF: q.SourceVRF, Selector: q.regionalSelector()})
		if err != nil {
			return l, err
		}
		d.inspectSwitch(l, station, q.SourceVRF, targets)
		if extended {
			d.inspectPort(&l, station, targets)
		}
	} else if len(station.Associations.Candidates) > 0 {
		d.gap("wireless.uplink_unverified")
	}
	if r, ok := refs["baseline"]; ok {
		if err := d.checkBaseline(ctx, path, r, targets, q, configTTL); err != nil {
			return l, err
		}
	}
	// Endpoint judgements and handoff digests always use the same scoped
	// AP keys. Only the local display layer keeps the corresponding names.
	if extended || isAssistant(ctx) {
		d.projectStation(station)
	}
	return l, nil
}

func (d *Diagnosis) inspectStation(result ac.StationDiagnosis, targets map[string]endpointDevice, details *endpointDetails) {
	station := result.Associations
	if details != nil && details.labels != nil {
		for _, c := range station.Candidates {
			if c.AP != "" {
				details.labels[ac.APKey(c.DeviceKey, c.AP)] = c.AP
			}
		}
	}
	stationConfirmed := result.AssociationVerified && completeControllers(station)
	for _, reason := range result.Reasons {
		d.gap("wireless." + reason)
	}
	if !result.Complete && len(result.Reasons) == 0 {
		d.gap("wireless.incomplete")
	}
	d.association(station, targets, stationConfirmed)
	d.stationFindings(result, details)
}

func (d *Diagnosis) stationFindings(result ac.StationDiagnosis, details *endpointDetails) {
	station := result.Associations
	for _, rep := range result.Reports {
		for _, finding := range rep.Findings {
			step := DiagnosticStep{Module: "wireless", Collection: station.CollectionID, Kind: string(finding.Layer), Basis: "inferred", Code: string(finding.Code)}
			if len(station.Candidates) == 1 {
				c := station.Candidates[0]
				step.ObservedAt, step.DeviceKey, step.ObservationID = c.ObservedAt, c.DeviceKey, c.ObservationID
				if details != nil && (len(c.Stations) != 1 || c.Stations[0].MAC != rep.MAC || rep.MAC.IsZero() || !rep.MAC.Unicast()) {
					step.ObservationID = ""
				}
			}
			if details != nil && finding.Level.Valid() {
				details.wireless[len(d.Steps)] = endpointFinding{
					level:     finding.Level,
					usesRadio: finding.Code == diagnose.CodeQuality && rep.Signal.ChannelUsageStatus != "" && rep.Signal.ChannelUsageStatus != "missing",
				}
			}
			d.Steps = append(d.Steps, step)
			if finding.Level >= diagnose.LevelWarn {
				d.Status = "findings"
			}
		}
	}
}

// A switch observation may belong to another host reusing the same IP.
// Keep that observation, but never attach its policy to the wireless client.
func (d *Diagnosis) switchIdentity(l telemetry.CollectionLocation, result ac.StationDiagnosis) bool {
	cs := result.Associations.Candidates
	if len(cs) == 0 {
		return true
	}
	if len(cs) != 1 || len(cs[0].Stations) != 1 || l.Location.MAC.IsZero() {
		return false
	}
	if cs[0].Stations[0].MAC.String() != l.Location.MAC.String() {
		d.gap("wireless.endpoint_identity_conflict")
		return false
	}
	return result.AssociationVerified
}

func (d *Diagnosis) inspectSwitch(l telemetry.CollectionLocation, result ac.StationDiagnosis, vrf string, targets map[string]endpointDevice) {
	for _, issue := range l.Issues {
		d.gap("swtele." + issue.Code)
	}
	for _, id := range l.Evidence {
		d.addRef(id)
	}
	if l.Status != "ok" && l.Status != "findings" && len(l.Issues) == 0 {
		d.gap("swtele.incomplete")
	}
	if l.Status == "findings" {
		d.Status = "findings"
	}
	allowPolicy := d.switchIdentity(l, result) && authorizedAttachment(l)
	join := pathReport{SWTele: &telemetry.CollectionPath{CollectionID: l.CollectionID, Members: l.Members}}
	port, unique := l.Location.Attachment()
	if !unique {
		d.gap("swtele.attachment_unverified")
	}
	station := result.Associations
	if len(station.Candidates) > 0 || advertisedAP(port) {
		// A matching client MAC does not prove that this switch serves its AP.
		allowPolicy = allowPolicy && vrf == "" && join.joinWireless(station, l.Location)
		if !allowPolicy {
			d.gap("wireless.uplink_unverified")
		}
	}
	for _, p := range slices.Concat(l.Location.Access, l.Location.Candidates) {
		step := d.switchStep(&join, l, p, port, unique)
		if !allowPolicy && l.AccessChecked {
			step.Basis = "inferred"
		}
		if step.Basis == "observed" && allowPolicy {
			if _, collision := targets[step.DeviceKey]; collision {
				delete(targets, step.DeviceKey)
				d.gap("baseline.endpoint_identity_conflict")
				allowPolicy = false
			} else {
				targets[step.DeviceKey] = endpointDevice{p.ObservedAt, p.Interface}
			}
		}
		d.Steps = append(d.Steps, step)
	}
	if len(station.Candidates) > 0 && allowPolicy {
		member, _ := join.switchMember(port.Mgmt)
		d.Steps = append(d.Steps, DiagnosticStep{Module: "swtele", DeviceKey: member.DeviceKey, Collection: l.CollectionID, Kind: "ap_uplink", Basis: "observed", Code: "station_mac_vlan_and_advertised_ap", Interface: port.Interface, AP: station.Candidates[0].AP, VLAN: port.VLAN, ObservedAt: port.RoleObservedAt, ObservationID: l.AccessNeighbor})
	}
}

func (d *Diagnosis) association(r wireless.AssociationReport, targets map[string]endpointDevice, confirmed bool) {
	if len(r.Candidates) > 1 {
		d.gap("wireless.multiple_associations")
	}
	for _, c := range r.Candidates {
		step := DiagnosticStep{Module: "wireless", Collection: r.CollectionID, Kind: "association", Basis: "observed", Code: "station", DeviceKey: c.DeviceKey, AP: c.AP, ObservedAt: c.ObservedAt, ObservationID: c.ObservationID}
		if len(c.Stations) != 1 || c.ObservationID == "" || c.ObservedAt.IsZero() {
			d.gap("wireless.station_unverified")
			step.Basis = "inferred"
		} else {
			st := c.Stations[0]
			step.MAC, step.VLAN = st.MAC.String(), st.VLAN
			if !confirmed {
				step.Basis = "inferred"
			}
			if confirmed && c.DeviceKey != "" && len(r.Candidates) == 1 && !st.MAC.IsZero() && st.MAC.Unicast() {
				targets[c.DeviceKey] = endpointDevice{at: c.ObservedAt}
			}
			d.authorization(c, st, step, confirmed && len(r.Candidates) == 1)
		}
		d.Steps = append(d.Steps, step)
	}
}

func (d *Diagnosis) authorization(c wireless.AssociationCandidate, st wireless.AssociatedStation, step DiagnosticStep, confirmed bool) {
	switch {
	case st.SessionGap != "":
		d.gap("wireless." + st.SessionGap)
		return
	case len(st.Sessions) > 1:
		d.gap("wireless.ambiguous_authorization")
		return
	case len(st.Sessions) == 0:
		d.gap("wireless.authorization_unobserved")
		return
	}
	s := st.Sessions[0]
	if !matchesStation(c, st, s) || s.AuthorizedVLAN == 0 {
		d.gap("wireless.authorization_unverified")
		return
	}
	step.ObservedAt, step.ObservationID = s.ObservedAt, s.ObservationID
	step.Kind, step.Code, step.AuthorizedVLAN = "authorization", "authorized_vlan", s.AuthorizedVLAN
	if confirmed && st.VLAN != 0 && st.VLAN != s.AuthorizedVLAN {
		step.Code = "vlan_conflict"
		d.Status = "findings"
		d.gap("wireless.vlan_conflict")
	}
	d.Steps = append(d.Steps, step)
}

func (d *Diagnosis) checkBaseline(ctx context.Context, path string, ref store.Run, targets map[string]endpointDevice, q pathRequest, configTTL time.Duration) error {
	if len(targets) == 0 {
		d.gap("baseline.unbound_endpoint")
		return nil
	}
	keys := slices.Sorted(maps.Keys(targets))
	rows, err := store.OutcomesFor(ctx, path, store.CollectionRef{Environment: d.Environment, Module: ref.Module, ID: ref.ID}, keys)
	if errors.Is(err, store.ErrReplayUnavailable) {
		d.gap("baseline.assessment_unavailable")
		return nil
	}
	if err != nil {
		return err
	}
	verified, err := d.verifiedConfigurations(ctx, path, ref.ID, rows, q)
	if err != nil {
		return err
	}
	found := map[string]bool{}
	applicable := map[string]bool{}
	for _, o := range rows {
		when, ok := targets[o.DeviceKey]
		if !ok || verified[o.DeviceKey].IsZero() || !relevantPolicy(o, when.port) {
			continue
		}
		excluded := o.Status == "disabled" || o.Status == "unsupported" || o.Status == "not_applicable" || o.Status == "waived"
		applicable[o.DeviceKey] = applicable[o.DeviceKey] || !excluded
		if excluded {
			continue
		}
		// Even historical replay must bind configuration to the access event.
		if when.at.IsZero() || o.ObservedAt.IsZero() || when.at.Sub(o.ObservedAt).Abs() > configTTL {
			d.gap("baseline.time_unverified")
			continue
		}
		if !verified[o.DeviceKey].Equal(o.ObservedAt) || o.ObservationID != store.ObservationID(ref.ID, o.DeviceKey, 0) || o.Policy == "" || o.Status != "pass" && o.Status != "fail" {
			d.gap("baseline.rule_unverified")
			continue
		}
		found[o.DeviceKey] = true
		d.Steps = append(d.Steps, DiagnosticStep{Module: ref.Module, Collection: ref.ID, Kind: "device_policy", Interface: when.port, Subject: o.Subject, Basis: "inferred", Code: o.Rule + "." + o.Status, DeviceKey: o.DeviceKey, ObservedAt: o.ObservedAt, ObservationID: o.ObservationID})
		if o.Status == "fail" {
			d.Status = "findings"
		}
	}
	d.notePolicyCoverage(keys, found, applicable)
	return nil
}

func (d *Diagnosis) notePolicyCoverage(keys []string, found, applicable map[string]bool) {
	for _, key := range keys {
		if found[key] {
			continue
		}
		// Report exclusions separately. Collecting again cannot enable
		// a rule, lift a waiver or add platform support.
		if active, seen := applicable[key]; seen && !active {
			d.gap("baseline.policy_excluded")
			continue
		}
		d.gap("baseline.coverage_incomplete")
	}
}

func (d *Diagnosis) verifiedConfigurations(ctx context.Context, path, id string, rows []assess.Observation, q pathRequest) (map[string]time.Time, error) {
	// Read only the endpoint's controllers and edge devices, never the
	// configuration bodies of every device in this environment.
	verified := map[string]time.Time{}
	for _, o := range rows {
		if _, ok := verified[o.DeviceKey]; ok {
			continue
		}
		verified[o.DeviceKey] = time.Time{}
		m, err := store.PinnedMember(ctx, path, store.CollectionRef{Environment: d.Environment, Module: "baseline", ID: id}, o.DeviceKey)
		if errors.Is(err, store.ErrUnattestedCommand) || errors.Is(err, store.ErrReplayUnavailable) {
			d.gap("baseline.receipt_unverified")
			continue
		}
		if err != nil {
			return nil, err
		}
		if !q.regionalSelector().Match(m.Device) {
			continue
		}
		if m.Receipt.Source != cache.SourceCollected || m.Receipt.IdentityConflict() || m.Receipt.DeviceKey() != o.DeviceKey || m.Capture.Host.Unmap() != m.Device.Mgmt.Unmap() || len(m.Capture.Outputs) != 1 {
			d.gap("baseline.receipt_unverified")
			continue
		}
		output := m.Capture.Outputs[0]
		if output.Command != "running-config" || !output.OK() || output.RecordedAt.After(time.Now()) || !policy.ConfigurationReceipt(m.Receipt, output.RecordedAt) {
			d.gap("baseline.receipt_unverified")
			continue
		}
		if !policy.ValidConfigurationBody(output.Raw) {
			d.gap("baseline.invalid_configuration")
			continue
		}
		verified[o.DeviceKey] = output.RecordedAt
	}
	return verified, nil
}

// Device-wide rules apply to the controller or edge switch. A failing
// neighbor port is never evidence about this station's attachment.
func relevantPolicy(o assess.Observation, port string) bool {
	if !strings.HasPrefix(o.Rule, "nac.") && !strings.HasPrefix(o.Rule, "aaa.") {
		return false
	}
	if o.Subject == "device" {
		return o.Rule != "nac.ports"
	}
	var subject assess.Subject
	if err := subject.UnmarshalText([]byte(o.Subject)); err != nil {
		return false
	}
	parts := subject.Parts()
	if len(parts) == 0 || parts[0].Key == "" {
		return false
	}
	base := parts[0]
	match := func(name string) bool { return port != "" && profiles.Interfaces().Equal(name, port) }
	switch base.Kind {
	case "interface":
		return match(base.Key)
	case "binding":
		if o.Rule != "nac.domain" {
			return false
		}
		method, name, _ := strings.Cut(base.Key, " ")
		if base.Key == "global" {
			return true
		}
		if method != "mac" && method != "dot1x" {
			return false
		}
		// A WLAN template cannot be attributed to a particular wired port.
		return name == "global" || match(name)
	case "aaa", "aaa-group", "line":
		return strings.HasPrefix(o.Rule, "aaa.")
	case "nac":
		return strings.HasPrefix(o.Rule, "nac.") && o.Rule != "nac.ports"
	}
	return false
}

func (d *Diagnosis) trace(ctx context.Context, path string, q pathRequest, refs map[string]pathCollection) error {
	report := pathReport{Source: q.Source, Destination: q.Destination, Environment: d.Environment}
	doc := newOutcome("path")
	for _, mod := range pathDomains {
		ref, ok := refs[mod]
		if !ok {
			continue
		}
		if err := report.trace(ctx, path, q, ref, doc, input{}); err != nil {
			return err
		}
	}
	if err := report.joinScoped(ctx, path, q, doc); err != nil {
		return err
	}
	for _, issue := range doc.issues {
		d.gap(property(issue, "code"))
	}
	for _, id := range doc.evidence {
		d.addRef(id)
	}
	if doc.status == "findings" {
		d.Status = "findings"
	}
	if isAssistant(ctx) {
		report.projectWireless()
	}
	for _, s := range report.segments() {
		d.Steps = append(d.Steps, DiagnosticStep{Module: s.Module, Collection: s.Collection, Branch: s.Branch, NextHop: s.NextHop, Device: s.Device, Kind: s.Kind, Basis: s.Basis, Code: s.Reason, DeviceKey: s.DeviceKey, Interface: s.Interface, VLAN: s.VLAN, VRF: s.VRF, ObservedAt: s.ObservedAt, ObservationID: s.Observation})
	}
	return nil
}
