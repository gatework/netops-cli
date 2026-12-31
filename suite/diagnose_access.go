package suite

import (
	"slices"

	"github.com/gatework/swtele"
	access "github.com/gatework/swtele/locate"
	telemetry "github.com/gatework/swtele/operator"
	"github.com/gatework/wireless"
	ac "github.com/gatework/wireless/operator"
)

// Keep AP registration, physical cabling and station forwarding independent.
// A matching management name or a controller tunnel cannot establish all three.
func (d *Diagnosis) inspectAP(result ac.StationDiagnosis) {
	a := result.Associations
	if !result.AssociationVerified || !completeControllers(a) || len(a.Candidates) != 1 {
		return
	}
	c := a.Candidates[0]
	att := c.Attachment
	switch att.Forwarding {
	case wireless.ForwardAtAP:
	case wireless.ForwardAtController:
		d.gap("wireless.controller_forwarding")
	default:
		d.gap("wireless.forwarding_mode_unverified")
	}
	if att.Gap != "" {
		d.gap("wireless." + att.Gap)
		return
	}
	if att.ObservationID == "" || !contemporaneous(c.ObservedAt, att.ObservedAt) || att.MAC.IsZero() || !att.MAC.Unicast() {
		d.gap("wireless.ap_identity_unverified")
		return
	}
	d.addRef(att.ObservationID)
	d.Steps = append(d.Steps, DiagnosticStep{Module: "wireless", Kind: "ap_identity", Basis: "observed", Code: "hardware_verified", DeviceKey: c.DeviceKey, Collection: a.CollectionID, AP: c.AP, ObservedAt: att.ObservedAt, ObservationID: att.ObservationID})
}

func (d *Diagnosis) inspectPort(l *telemetry.CollectionLocation, station ac.StationDiagnosis, targets map[string]endpointDevice) {
	for _, gap := range l.AccessGaps {
		d.gap("swtele." + gap)
	}
	p, ok := l.Location.Attachment()
	if !ok {
		l.AccessDeviceID = ""
		return
	}
	local := l.AccessPort
	if local.State == "" || local.DeviceKey == "" || swtele.InterfaceKey(local.Interface) != swtele.InterfaceKey(p.Interface) {
		l.AccessDeviceID = ""
		d.gap("swtele.port_state_unverified")
		return
	}
	d.accessState(l.CollectionID, "port_state", local, p.VLAN)
	target, bound := targets[local.DeviceKey]
	if !bound || target.port == "" {
		l.AccessDeviceID = ""
		// A missing forwarding mode leaves only the hardware binding. Never
		// attach the edge policy or walk upstream on behalf of that client.
		a := station.Associations
		if !station.AssociationVerified || !completeControllers(a) || len(a.Candidates) != 1 || !verifiedAP(a.Candidates[0], l.Location) {
			return
		}
		c := a.Candidates[0]
		if len(c.Stations) != 1 || swtele.MAC(c.Stations[0].MAC) != l.Location.MAC || c.Stations[0].VLAN != p.VLAN || !contemporaneous(local.ObservedAt, c.ObservedAt, c.Attachment.ObservedAt, p.ObservedAt, p.RoleObservedAt) {
			return
		}
		d.Steps = append(d.Steps, DiagnosticStep{Module: "swtele", Kind: "ap_uplink", Basis: "observed", Code: "ap_physical_only", DeviceKey: local.DeviceKey, Collection: l.CollectionID, Interface: p.Interface, AP: c.AP, ObservedAt: p.RoleObservedAt, ObservationID: l.AccessNeighbor})
		return
	}
	for _, u := range l.Uplinks {
		d.accessState(l.CollectionID, "uplink", u, p.VLAN)
	}
}

func (d *Diagnosis) accessState(id, kind string, p telemetry.PortObservation, vlan int) {
	for _, ref := range p.Evidence {
		d.addRef(ref)
	}
	d.Steps = append(d.Steps, DiagnosticStep{Module: "swtele", Kind: kind, Basis: "observed", Code: p.State, DeviceKey: p.DeviceKey, Collection: id, Interface: p.Interface, VLAN: vlan, ObservedAt: p.ObservedAt, ObservationID: p.ObservationID})
	if p.State == "down" {
		d.Status = "findings"
	}
}

func authorizedAttachment(l telemetry.CollectionLocation) bool {
	return len(l.Issues) == 0 && (l.Status == "ok" || l.Status == "findings") && l.Location.Confidence != access.Device &&
		!l.Location.MAC.IsZero() && !l.Location.MAC.Multicast() && (!l.AccessChecked || l.AccessPort.State == "up")
}

func (d *Diagnosis) switchStep(join *pathReport, l telemetry.CollectionLocation, p, port access.Port, unique bool) DiagnosticStep {
	step := DiagnosticStep{Module: "swtele", Collection: l.CollectionID, Kind: "access", Basis: "inferred", Code: string(l.Location.Confidence), Interface: p.Interface, VLAN: p.VLAN, ObservedAt: p.ObservedAt, VRF: l.Location.RoutingVRF}
	if !l.Location.MAC.IsZero() {
		step.MAC = l.Location.MAC.String()
	}
	m, ok := join.switchMember(p.Mgmt)
	if !ok {
		d.gap("swtele.member_identity_unverified")
		return step
	}
	step.DeviceKey, step.Device = m.DeviceKey, m.Name
	if !unique || port.Mgmt != p.Mgmt || port.Interface != p.Interface || !p.Up || p.VLAN <= 0 || !contemporaneous(p.ObservedAt, p.RoleObservedAt) ||
		l.AccessChecked && (l.AccessPort.State != "up" || l.AccessPort.DeviceKey != step.DeviceKey || swtele.InterfaceKey(l.AccessPort.Interface) != swtele.InterfaceKey(p.Interface)) {
		d.gap("swtele.port_unverified")
		return step
	}
	step.Basis, step.ObservationID = "observed", l.AccessFDB
	return step
}

func advertisedAP(p access.Port) bool {
	return slices.ContainsFunc(p.Peers, func(peer access.Peer) bool { return peer.Kind == access.PeerAP })
}
