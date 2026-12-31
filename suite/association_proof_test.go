package suite

import (
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	store "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele"
	access "github.com/gatework/swtele/locate"
	telemetry "github.com/gatework/swtele/operator"
	ac "github.com/gatework/wireless/operator"
)

func TestStationPathNeedsCompleteUniqueProof(t *testing.T) {
	root := diagnosisRoot(t)
	now := time.Now().UTC()
	seed := publishStation(t.Context(), t, root, "seed", "AP-1", now)
	seed.Capture.Outputs = seed.Capture.Outputs[:1]
	seed.Receipt.Dimensions = seed.Receipt.Dimensions[:1]
	path := filepath.Join(root, "lab.sqlite")
	q := pathRequest{Source: "192.0.2.10", Destination: "192.0.2.11"}
	mac, _ := swtele.ParseMAC("02:00:5e:10:00:01")
	port := access.Port{Mgmt: "192.0.2.1", Interface: "Eth1/1", Up: true, VLAN: 100, ObservedAt: now, RoleObservedAt: now, Peers: []access.Peer{{Kind: access.PeerAP, Name: "AP-1"}}}
	for _, id := range []string{"ok", "missing", "failed", "duplicate"} {
		t.Run(id, func(t *testing.T) {
			m := seed
			m.Locations = slices.Clone(seed.Locations)
			for i := range m.Locations {
				m.Locations[i].ObservationID = store.ObservationID(id, m.Receipt.DeviceKey(), 0)
			}
			var members []store.Member
			switch id {
			case "missing":
				m.Receipt.Dimensions = nil
				invalid := store.Collection{Module: "wireless", ID: id, Started: now, Finished: now, Devices: []store.Member{m}}
				if err := store.Publish(t.Context(), root, "lab", invalid); !errors.Is(err, store.ErrUnattestedCommand) {
					t.Fatalf("missing command proof admitted: %v", err)
				}
				// A witnessed command without client coverage must still not
				// establish the wireless junction.
				m.Receipt = seed.Receipt.Clone()
				m.Receipt.Dimensions[0].Dimension = "other"
			case "failed":
				other := device.Device{ID: "ac2", Platform: "h3c_wireless", Mgmt: netip.MustParseAddr("192.0.2.3")}
				failed := store.Member{Device: other}
				failed.Receipt.Device = other
				failed.Receipt.Failure = "unreachable"
				members = append(members, failed)
			case "duplicate":
				extra := m.Locations[1]
				extra.Location = "AP-2"
				m.Locations = append(m.Locations, extra)
				extra.Subject = "192.0.2.20"
				m.Locations = append(m.Locations, extra)
			}
			if err := store.Publish(t.Context(), root, "lab", store.Collection{Module: "wireless", ID: id, Started: now, Finished: now, Devices: append(members, m)}); err != nil {
				t.Fatal(err)
			}
			loc := access.Location{Confidence: access.Exact, MAC: mac, Access: []access.Port{port}}
			r := pathReport{SWTele: &telemetry.CollectionPath{CollectionID: "sw", Members: []telemetry.PathMember{{DeviceKey: "leaf", Management: port.Mgmt, Evidence: []string{"obs"}}}}}
			r.SWTele.Trace.From = loc
			doc := newOutcome("path")
			if err := r.associations(t.Context(), path, q, pathCollection{ID: id}, doc, nil); err != nil {
				t.Fatal(err)
			}
			r.join(q, doc)
			want := 0
			// Even a complete client table cannot bind a same-named AP without
			// a hardware witness and an explicit local forwarding observation.
			if id == "ok" && !slices.ContainsFunc(doc.issues, func(issue input) bool { return issue["code"] == "wireless.uplink_unverified" }) {
				t.Fatal("missing AP proof was not reported")
			}
			if len(r.Junctions) != want {
				t.Fatalf("joins %v gaps %v", r.Junctions, doc.issues)
			}
			if id != "ok" {
				return
			}
			station, err := ac.DiagnoseStation(t.Context(), ac.AssociationRequest{DBPath: path, CollectionID: id, Subject: q.Source})
			if err != nil {
				t.Fatal(err)
			}
			loc.MAC, _ = swtele.ParseMAC("02:00:5e:10:00:02")
			targets := map[string]endpointDevice{}
			d := Diagnosis{}
			d.inspectSwitch(telemetry.CollectionLocation{Location: loc, Members: r.SWTele.Members, Status: "ok"}, station, "", targets)
			if len(targets) != 0 || !slices.Contains(d.Gaps, "wireless.endpoint_identity_conflict") {
				t.Fatalf("wrong policy targets %v gaps %v", targets, d.Gaps)
			}
		})
	}
}
