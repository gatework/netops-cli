package suite

import (
	"context"
	"encoding/json"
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
		Subject: mac.String(), CollectionID: "ac", Controllers: []wireless.AssociationController{{Status: evidence.StatusComplete, ObservedAt: now}},
		Candidates: []wireless.AssociationCandidate{{DeviceKey: "controller", ObservationID: "obs-ac", ObservedAt: now, AP: "AP-1", Stations: []wireless.AssociatedStation{{MAC: station, VLAN: 20}}}},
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
			port := access.Port{Mgmt: "192.0.2.1", Interface: "Eth1/1", Up: true, VLAN: 20, ObservedAt: now.Add(-tc.age), RoleObservedAt: now.Add(-tc.age), Peers: []access.Peer{{Kind: access.PeerAP, Name: tc.peer}}}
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
