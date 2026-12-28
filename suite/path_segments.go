package suite

import (
	"cmp"
	"strconv"
	"time"

	fabric "github.com/gatework/fabric/operator"
	access "github.com/gatework/swtele/locate"
	"github.com/gatework/swtele/path"
)

// A segment identifies the observation or member that supports one step. A
// forwarding-table entry proves a lookup decision, not that a packet traversed it.
type pathSegment struct {
	Module        string    `json:"module"`
	Collection    string    `json:"collection_id"`
	Branch        string    `json:"branch"`
	Kind          string    `json:"kind"`
	Basis         string    `json:"basis" jsonschema:"observed, inferred or missing"`
	Reason        string    `json:"reason"`
	Device        string    `json:"device,omitempty"`
	DeviceKey     string    `json:"device_key,omitempty"`
	Interface     string    `json:"interface,omitempty"`
	NextHop       string    `json:"next_hop,omitempty"`
	VLAN          int       `json:"vlan,omitempty"`
	VRF           string    `json:"vrf,omitempty"`
	ObservedAt    time.Time `json:"observed_at,omitzero"`
	ObservedUntil time.Time `json:"observed_until,omitzero"`
	Observation   string    `json:"observation_id,omitempty"`
}

func (r *pathReport) segments() []pathSegment {
	segments := []pathSegment{}
	for _, report := range r.Wireless {
		for _, candidate := range report.Candidates {
			segments = append(segments, pathSegment{Module: "wireless", Collection: report.CollectionID, Branch: report.Subject, Kind: "wireless_association", Basis: "observed", Reason: "controller_client_table", DeviceKey: candidate.DeviceKey, NextHop: candidate.AP, ObservedAt: candidate.ObservedAt, Observation: candidate.ObservationID})
		}
		for _, ac := range report.Controllers {
			if !ac.Status.Complete() || ac.Failure != "" {
				segments = append(segments, pathSegment{Module: "wireless", Collection: report.CollectionID, Branch: report.Subject, Kind: "wireless_association", Basis: "missing", Reason: cmp.Or(ac.Failure, string(ac.Status), "client_table_unavailable"), Device: ac.Device.Name, DeviceKey: ac.DeviceKey})
			}
		}
	}
	if r.SWTele != nil {
		segments = append(segments, r.switchSegments()...)
	}
	if r.Fabric != nil {
		segments = append(segments, r.fabricSegments()...)
	}
	return segments
}

func (r *pathReport) switchSegments() []pathSegment {
	var result []pathSegment
	start := func(branch, kind string) pathSegment {
		return pathSegment{Module: "swtele", Collection: r.SWTele.CollectionID, Branch: branch, Kind: kind}
	}
	addMember := func(s pathSegment) {
		if m, ok := r.switchMember(s.Device); ok {
			s.DeviceKey = m.DeviceKey
			if s.ObservedAt.IsZero() {
				s.ObservedAt, s.ObservedUntil = m.FirstObservedAt, m.ObservedAt
			}
		}
		result = append(result, s)
	}
	t := r.SWTele.Trace
	for _, end := range []access.Location{t.From, t.To} {
		for _, p := range end.Access {
			s := start(end.Query, "access")
			s.Basis, s.Reason = "observed", string(end.Confidence)
			s.Device, s.Interface, s.VLAN, s.ObservedAt = p.Mgmt, p.Interface, p.VLAN, p.ObservedAt
			addMember(s)
		}
	}
	for _, h := range t.Hops {
		s := start("source_to_destination", "switch_forwarding")
		s.Basis, s.Reason = "inferred", "topology_and_forwarding_tables"
		if h.Unchecked {
			s.Basis, s.Reason = "missing", "link_forwarding_unverified"
		}
		s.Device, s.Interface, s.VLAN = h.Name, cmp.Or(h.Out, h.In), h.VLAN
		if h.Device != nil {
			s.Device = h.Device.Identity.Mgmt.String()
		}
		addMember(s)
	}
	for i, route := range t.Routes {
		branch := "route/" + strconv.Itoa(i+1)
		for _, step := range route.Steps {
			s := start(branch, "route_lookup")
			s.Basis, s.Reason = "inferred", step.Source
			if step.Source == "fib" {
				s.Basis = "observed"
			}
			s.Device, s.Interface, s.VRF, s.ObservedAt = step.Mgmt.String(), step.Interface, step.VRF, step.ObservedAt
			if step.Address.IsValid() {
				s.NextHop = step.Address.String()
			}
			addMember(s)
		}
		if !route.Delivered {
			s := start(branch, "route_stop")
			s.Basis, s.Reason, s.Device, s.VRF = "missing", route.Stop.Reason, route.Stop.Device, route.Stop.VRF
			if route.Stop.Mgmt.IsValid() {
				s.Device = route.Stop.Mgmt.String()
			}
			addMember(s)
		}
	}
	if t.Status != path.Found && len(t.Routes) == 0 {
		s := start("source_to_destination", "forwarding_gap")
		s.Basis, s.Reason = "missing", cmp.Or(t.Reason, "forwarding_unconfirmed")
		result = append(result, s)
	}
	return result
}

func (r *pathReport) fabricSegments() []pathSegment {
	var result []pathSegment
	for _, entry := range []struct {
		query  string
		source bool
	}{{r.Source, true}, {r.Destination, false}} {
		candidates := r.Fabric.DestinationCandidates
		if entry.source {
			candidates = r.Fabric.SourceCandidates
		}
		for _, c := range candidates.Attached {
			s := pathSegment{Module: "fabric", Collection: r.Fabric.CollectionID, Branch: entry.query, Kind: "fabric_attachment", Basis: "observed", Reason: "local_endpoint_table", Device: c.Switch, Interface: c.Port, VLAN: int(c.VLAN)}
			if m, ok := r.fabricMember(c.Switch); ok {
				s.DeviceKey, s.ObservedAt, s.ObservedUntil = m.DeviceKey, m.FirstObservedAt, m.ObservedAt
			}
			result = append(result, s)
		}
	}
	t := r.Fabric.Trace
	s := pathSegment{Module: "fabric", Collection: r.Fabric.CollectionID, Branch: "source_to_destination", Kind: "fabric_forwarding", Device: t.From.Switch, Interface: t.From.Port, NextHop: t.To.Switch, VRF: t.From.VRF, Basis: "inferred", Reason: t.Mode}
	if len(t.Hops) == 0 || t.Verdict == fabric.PathVerdictUnknown {
		s.Basis, s.Reason = "missing", "forwarding_unconfirmed"
	}
	if t.Break != nil {
		s.Reason = t.Break.Evidence
	}
	if m, ok := r.fabricMember(t.From.Switch); ok {
		s.DeviceKey, s.ObservedAt, s.ObservedUntil = m.DeviceKey, m.FirstObservedAt, m.ObservedAt
	}
	return append(result, s)
}

func (r *pathReport) checkFreshness(doc *taskResult, ttl time.Duration, scope input) {
	cutoff := doc.generated.Add(-ttl)
	missing := func(module, code string) {
		doc.gap(code)
		doc.suggest(module+".collect", r.Environment, scope)
	}
	for _, ref := range r.Collections {
		if ref.Finished.After(doc.generated) {
			missing(ref.Module, ref.Module+".time_unverified")
		} else if ref.Finished.IsZero() || ref.Finished.Before(cutoff) {
			missing(ref.Module, "stale_"+ref.Module)
		}
	}
	for _, segment := range r.Segments {
		if segment.Basis == "missing" {
			continue
		}
		switch {
		case segment.ObservedAt.IsZero():
			missing(segment.Module, segment.Module+".observation_time_unavailable")
		case segment.ObservedAt.After(doc.generated) || segment.ObservedUntil.After(doc.generated) || !segment.ObservedUntil.IsZero() && segment.ObservedUntil.Before(segment.ObservedAt):
			missing(segment.Module, segment.Module+".time_unverified")
		case segment.ObservedAt.Before(cutoff):
			missing(segment.Module, "stale_"+segment.Module)
		}
	}
}
