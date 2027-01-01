package suite

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	access "github.com/gatework/swtele/locate"
	telemetry "github.com/gatework/swtele/operator"
	"github.com/gatework/wireless"
	ac "github.com/gatework/wireless/operator"
)

func TestDiagnosisProjectsWirelessPath(t *testing.T) {
	root := diagnosisRoot(t)
	const name = "private-ap-23"
	m := publishStation(t.Context(), t, root, "station", name, time.Now().UTC())
	key := ac.APKey(m.Receipt.DeviceKey(), name)
	req := DiagnoseRequest{Environment: "lab", Target: "192.0.2.10", To: "192.0.2.99", Collections: []string{"wireless=station"}}
	for _, tc := range []struct {
		name      string
		assistant bool
		want      string
	}{{"operator", false, name}, {"assistant", true, key}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.WithValue(t.Context(), assistantKey{}, tc.assistant)
			d, err := Diagnose(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			var direct, viaPath string
			for _, step := range d.Steps {
				switch step.Kind {
				case "association":
					if step.Code != "station" {
						continue
					}
					direct = step.AP
				case "wireless_association":
					viaPath = step.NextHop
				}
			}
			wire, err := json.Marshal(d)
			if err != nil || direct != tc.want || viaPath != tc.want || tc.assistant && strings.Contains(string(wire), name) {
				t.Fatalf("inconsistent association across steps: direct=%q path=%q", direct, viaPath)
			}
		})
	}
}

func TestDiagnosisRequiresVerifiedSwitchPolicyTarget(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	mac, err := swtele.ParseMAC("00:11:22:33:44:55")
	if err != nil {
		t.Fatal(err)
	}
	station, err := wireless.ParseMAC(mac.String())
	if err != nil {
		t.Fatal(err)
	}
	r := ac.StationDiagnosis{AssociationVerified: true, Associations: wireless.AssociationReport{
		Subject: mac.String(), CollectionID: "ac", Controllers: []wireless.AssociationController{{DeviceKey: "controller", Status: evidence.StatusComplete, ObservedAt: now}},
		Candidates: []wireless.AssociationCandidate{{DeviceKey: "controller", ObservationID: "obs-ac", ObservedAt: now, AP: "AP-1", Attachment: wireless.AssociationAttachment{MAC: wireless.MAC{2, 1}, ObservedAt: now, ObservationID: "obs-ap", Forwarding: wireless.ForwardAtAP}, Stations: []wireless.AssociatedStation{{MAC: station, VLAN: 20}}}},
	}}
	for _, tc := range []struct {
		name, peer, vrf string
		age             time.Duration
		want            bool
	}{
		{"match", "AP-1", "", 0, true},
		{"other AP", "AP-2", "", 0, false},
		{"old port", "AP-1", "", joinWindow + time.Second, false},
		{"unverified VRF", "AP-1", "blue", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			port := access.Port{Mgmt: "192.0.2.1", Interface: "Eth1/1", Up: true, VLAN: 20, ObservedAt: now.Add(-tc.age), RoleObservedAt: now.Add(-tc.age), Peers: []access.Peer{{Kind: access.PeerAP, Name: tc.peer, ChassisMAC: swtele.MAC{2, 1}}}}
			l := telemetry.CollectionLocation{CollectionID: "sw", Status: "ok", Location: access.Location{Confidence: access.Exact, MAC: mac, Access: []access.Port{port}}, Members: []telemetry.PathMember{{DeviceKey: "leaf", Management: port.Mgmt, Evidence: []string{"obs-fdb"}}}}
			d := Diagnosis{Status: "ok"}
			targets := map[string]endpointDevice{}
			d.inspectSwitch(l, r, tc.vrf, targets)
			_, matched := targets["leaf"]
			if matched != tc.want || slices.Contains(d.Gaps, "wireless.uplink_unverified") == tc.want || len(d.Steps) == 0 {
				t.Fatalf("targets=%v gaps=%v", targets, d.Gaps)
			}
			d.projectStation(r)
			uplink := slices.IndexFunc(d.Steps, func(s DiagnosticStep) bool { return s.Kind == "ap_uplink" })
			if (uplink >= 0) != tc.want || tc.want && (d.Steps[uplink].DeviceKey != "leaf" || d.Steps[uplink].AP != ac.APKey("controller", "AP-1")) {
				t.Fatalf("unexpected uplink projection: %+v", d.Steps)
			}
		})
	}
}

func TestAPPortDoesNotImplyClientAttachment(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC()
	stationMAC := wireless.MAC{2, 0, 0, 0, 0, 1}
	apMAC := wireless.MAC{2, 0, 0, 0, 0, 2}
	for _, scenario := range []string{"wireless_absent", "ap_management_ip", "ap_chassis", "fallback", "member_reused", "unknown_mode"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			peer := access.Peer{Kind: access.PeerAP, Name: "ap1", ChassisMAC: swtele.MAC(apMAC)}
			p := access.Port{Mgmt: "192.0.2.1", Interface: "Eth1/1", VLAN: 100, Up: true, ObservedAt: at, RoleObservedAt: at, Peers: []access.Peer{peer}}
			loc := access.Location{IP: netip.MustParseAddr("192.0.2.10"), MAC: swtele.MAC(stationMAC), Confidence: access.Exact, Access: []access.Port{p}}
			l := telemetry.CollectionLocation{AccessChecked: true, AccessDeviceID: "leaf", CollectionID: "sw", Status: "ok", Location: loc, AccessPort: telemetry.PortObservation{DeviceKey: "edge", Interface: p.Interface, State: "up", ObservedAt: at}, Members: []telemetry.PathMember{{DeviceKey: "edge", Management: p.Mgmt, Evidence: []string{"fdb"}}}, Uplinks: []telemetry.PortObservation{{DeviceKey: "edge", Interface: "Eth1/2", State: "up"}}}
			a := ac.StationDiagnosis{AssociationVerified: true, Associations: wireless.AssociationReport{Controllers: []wireless.AssociationController{{DeviceKey: "controller", Status: evidence.StatusComplete, ObservedAt: at}}, Candidates: []wireless.AssociationCandidate{{DeviceKey: "controller", AP: "ap1", ObservationID: "station", ObservedAt: at, Attachment: wireless.AssociationAttachment{ObservationID: "ap", MAC: apMAC, ObservedAt: at, Forwarding: wireless.ForwardAtAP}, Stations: []wireless.AssociatedStation{{MAC: stationMAC, VLAN: 100}}}}}}
			switch scenario {
			case "wireless_absent":
				a = ac.StationDiagnosis{}
			case "ap_management_ip":
				l.Location.Access[0].Peers[0].Mgmt = loc.IP
			case "ap_chassis":
				l.Location.MAC = swtele.MAC(apMAC)
			case "fallback":
				l.AccessPort = telemetry.PortObservation{}
				l.AccessGaps = []string{"fdb_unverified"}
				l.Location.Access[0].Peers = nil
				a = ac.StationDiagnosis{}
			case "member_reused":
				l.Members = append(l.Members, telemetry.PathMember{DeviceKey: "edge", Management: "192.0.2.22", Evidence: []string{"second"}})
			case "unknown_mode":
				a.Associations.Candidates[0].Attachment.Forwarding = ""
			}
			d := Diagnosis{Status: "ok"}
			targets := map[string]endpointDevice{}
			d.inspectSwitch(l, a, "", targets)
			d.inspectPort(&l, a, targets)
			if len(targets) != 0 || l.AccessDeviceID != "" || slices.ContainsFunc(d.Steps, func(s DiagnosticStep) bool {
				return s.Kind == "access" && s.Basis == "observed" || s.Kind == "uplink" || s.Kind == "ap_uplink" && s.Code != "ap_physical_only"
			}) {
				t.Fatalf("unverified access used as endpoint: %+v targets=%v", d, targets)
			}
		})
	}
}
