package suite

import (
	"context"
	"slices"
	"strings"
	"time"

	overlay "github.com/gatework/fabric/operator"
	"github.com/gatework/swtele"
	access "github.com/gatework/swtele/locate"
	telemetry "github.com/gatework/swtele/operator"
	"github.com/gatework/wireless"
	ac "github.com/gatework/wireless/operator"
)

// Runtime evidence from different domains must be within five minutes.
const joinWindow = 5 * time.Minute

func contemporaneous(first time.Time, rest ...time.Time) bool {
	earliest, latest := first, first
	for _, t := range rest {
		if t.Before(earliest) {
			earliest = t
		}
		if t.After(latest) {
			latest = t
		}
	}
	return !earliest.IsZero() && latest.Sub(earliest) <= joinWindow
}

func completeControllers(record wireless.AssociationReport) bool {
	// A successful status can still represent an inherited observation, an
	// unverified public projection or a different observation window.
	return record.ClientScopeComplete() && !slices.ContainsFunc(record.Controllers, func(c wireless.AssociationController) bool {
		return c.Failure != ""
	})
}

func (r *pathReport) associations(ctx context.Context, path string, q pathRequest, ref pathCollection, doc *taskResult, in input) error {
	for i, address := range []string{q.Source, q.Destination} {
		selector := q.regionalSelector()
		if site := []string{q.SrcScope.Region, q.DstScope.Region}[i]; site != "" {
			selector = q.Selector.WithSites(site)
		}
		result, err := ac.DiagnoseStation(ctx, ac.AssociationRequest{DBPath: path, CollectionID: ref.ID, Subject: address, Selector: selector})
		if err != nil {
			return err
		}
		record := result.Associations
		verified := result.AssociationVerified
		r.verifiedWireless = append(r.verifiedWireless, verified)
		if !verified && len(record.Candidates) > 0 {
			for _, reason := range result.Reasons {
				doc.gap("wireless." + reason)
			}
		}
		// A path needs VLAN evidence, never the login identity or profile.
		for _, candidate := range record.Candidates {
			for _, station := range candidate.Stations {
				if station.SessionGap != "" {
					doc.gap("wireless." + station.SessionGap)
				}
				for j, s := range station.Sessions {
					station.Sessions[j] = wireless.AuthSession{Kind: s.Kind, MAC: s.MAC, APName: s.APName, SSID: s.SSID,
						AuthorizedVLAN: s.AuthorizedVLAN, ObservationID: s.ObservationID, ObservedAt: s.ObservedAt}
				}
			}
		}
		r.Wireless = append(r.Wireless, record)
		if !completeControllers(record) {
			doc.gap("wireless.client_coverage_incomplete")
			doc.suggest("wireless.collect", r.Environment, in)
		}
		if len(record.Candidates) > 1 {
			doc.gap("wireless.multiple_associations")
		}
		for _, candidate := range record.Candidates {
			doc.addEvidence(candidate.ObservationID)
		}
	}
	return nil
}

func (r *pathReport) join(q pathRequest, doc *taskResult) {
	if r.SWTele == nil && r.Fabric == nil {
		doc.gap("forwarding_evidence_unavailable")
		return
	}
	if r.SWTele != nil && r.Fabric != nil {
		r.joinFabric(q.Source, r.SWTele.Trace.From, r.Fabric.Trace.From, doc)
		r.joinFabric(q.Destination, r.SWTele.Trace.To, r.Fabric.Trace.To, doc)
	}
	for i, record := range r.Wireless {
		if len(record.Candidates) == 0 {
			continue
		}
		if r.SWTele == nil || i >= len(r.verifiedWireless) || !r.verifiedWireless[i] {
			doc.gap("wireless.uplink_unverified")
			continue
		}
		location, vrf := r.SWTele.Trace.From, q.SourceVRF
		if i == 1 {
			location, vrf = r.SWTele.Trace.To, q.DestinationVRF
		}
		if vrf != "" {
			doc.gap("wireless.routing_instance_unverified")
			continue
		}
		if !r.joinWireless(record, location) {
			doc.gap("wireless.uplink_unverified")
		}
	}
}

func (r *pathReport) switchMember(mgmt string) (telemetry.PathMember, bool) {
	var member telemetry.PathMember
	count := 0
	for _, m := range r.SWTele.Members {
		if m.Management == mgmt {
			member = m
			count++
		}
	}
	if count != 1 || mgmt == "" || member.DeviceKey == "" || len(member.Evidence) == 0 {
		return telemetry.PathMember{}, false
	}
	for _, m := range r.SWTele.Members {
		if m.Management != mgmt && m.DeviceKey == member.DeviceKey {
			return telemetry.PathMember{}, false
		}
	}
	return member, true
}

func (r *pathReport) fabricMember(name string) (overlay.PathMember, bool) {
	var member overlay.PathMember
	count := 0
	for _, m := range r.Fabric.Members {
		if name != "" && strings.EqualFold(name, m.Name) {
			member = m
			count++
		}
	}
	return member, count == 1 && member.DeviceKey != "" && len(member.Evidence) > 0
}

func (r *pathReport) joinFabric(address string, location access.Location, end overlay.PathEnd, doc *taskResult) {
	port, ok := location.Attachment()
	vrf := location.RoutingVRF
	if vrf == "" && len(location.Bindings) > 0 {
		vrf = location.Bindings[0].VRF
		for _, binding := range location.Bindings {
			if binding.VRF != vrf {
				vrf = ""
				break
			}
		}
	}
	if !ok || !port.Up || port.Mgmt == "" || port.VLAN == 0 || port.VLAN != int(end.VLAN) || vrf == "" || vrf != end.VRF || end.Port == "" || swtele.InterfaceKey(end.Port) != swtele.InterfaceKey(port.Interface) {
		doc.gap("fabric.attachment_unverified")
		return
	}
	mac, err := swtele.ParseMAC(string(end.MAC))
	if err != nil || mac.IsZero() || mac != location.MAC {
		doc.gap("fabric.endpoint_identity_unverified")
		return
	}
	observed, unique := r.switchMember(port.Mgmt)
	if !unique {
		doc.gap("swtele.member_identity_unverified")
		return
	}
	overlay, unique := r.fabricMember(end.Switch)
	if !unique || overlay.DeviceKey != observed.DeviceKey || overlay.Management != "" && overlay.Management != port.Mgmt || !contemporaneous(port.ObservedAt, port.RoleObservedAt, overlay.FirstObservedAt, overlay.ObservedAt) {
		doc.gap("fabric.member_or_time_unverified")
		return
	}
	r.Junctions = append(r.Junctions, pathJunction{Endpoint: address, Source: "swtele", Destination: "fabric", SourceCollection: r.SWTele.CollectionID, DestinationCollection: r.Fabric.CollectionID, VLAN: port.VLAN, VRF: vrf, Evidence: slices.Concat(observed.Evidence, overlay.Evidence), Device: port.Mgmt, Interface: port.Interface, Basis: "matching_observed_mac_port_vlan_and_routing_instance"})
}

func (r *pathReport) joinWireless(record wireless.AssociationReport, location access.Location) bool {
	port, ok := location.Attachment()
	if !ok || !port.Up || len(record.Candidates) != 1 || !completeControllers(record) {
		return false
	}
	c := record.Candidates[0]
	if c.AP == "" || c.ObservationID == "" || !contemporaneous(port.ObservedAt, port.RoleObservedAt, c.ObservedAt) || len(c.Stations) != 1 {
		return false
	}
	st := c.Stations[0]
	if st.SessionGap != "" || len(st.Sessions) > 1 || st.MAC.IsZero() || st.MAC.String() != location.MAC.String() || st.VLAN == 0 || st.VLAN != port.VLAN {
		return false
	}
	for _, session := range st.Sessions {
		if !matchesStation(c, st, session) || session.AuthorizedVLAN != 0 && session.AuthorizedVLAN != st.VLAN || !contemporaneous(session.ObservedAt, c.ObservedAt, port.ObservedAt, port.RoleObservedAt) {
			return false
		}
	}
	observed, identified := r.switchMember(port.Mgmt)
	if !identified || !verifiedAP(c, location) || c.Attachment.Forwarding != wireless.ForwardAtAP {
		return false
	}
	r.Junctions = append(r.Junctions, pathJunction{Endpoint: record.Subject, Source: "wireless", Destination: "swtele", SourceCollection: record.CollectionID, DestinationCollection: r.SWTele.CollectionID, VLAN: port.VLAN, Evidence: append(slices.Clone(observed.Evidence), c.ObservationID, c.Attachment.ObservationID), Device: port.Mgmt, Interface: port.Interface, Basis: "station_mac_vlan_and_advertised_ap"})
	return true
}

// A controller-local name is not a hardware identifier. Require the actual
// chassis address, independent AP registration and a contemporaneous FDB row.
func verifiedAP(c wireless.AssociationCandidate, location access.Location) bool {
	p, ok := location.Attachment()
	peer, unique := location.AccessPeer()
	a := c.Attachment
	if !ok || !unique || peer.Kind != access.PeerAP || !strings.EqualFold(peer.Name, c.AP) ||
		a.Gap != "" || a.MAC.IsZero() || !a.MAC.Unicast() || peer.ChassisMAC != swtele.MAC(a.MAC) ||
		a.ObservationID == "" || a.ObservationID == c.ObservationID || peer.Owns(location.IP, location.MAC) ||
		!contemporaneous(p.ObservedAt, p.RoleObservedAt, c.ObservedAt, a.ObservedAt) {
		return false
	}
	return true
}

func matchesStation(c wireless.AssociationCandidate, st wireless.AssociatedStation, s wireless.AuthSession) bool {
	return s.MAC == st.MAC && !st.MAC.IsZero() && s.ObservationID != "" && contemporaneous(c.ObservedAt, s.ObservedAt) &&
		(s.APName == "" || strings.EqualFold(s.APName, c.AP)) && (s.SSID == "" || st.SSID == "" || s.SSID == st.SSID)
}
