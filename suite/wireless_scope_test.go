package suite

import (
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	store "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele"
	access "github.com/gatework/swtele/locate"
	telemetry "github.com/gatework/swtele/operator"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

// Use the suite's positive control. Change only the second AC's client evidence.
func TestPathRequiresVerifiedWirelessPeers(t *testing.T) {
	root := diagnosisRoot(t)
	now := time.Now().UTC().Add(-time.Minute)
	seed := publishStation(t.Context(), t, root, "seed", "AP-1", now)
	seed.Capture.Outputs = seed.Capture.Outputs[:1]
	seed.Receipt.Dimensions = seed.Receipt.Dimensions[:1]
	mac, err := swtele.ParseMAC("02:00:5e:10:00:01")
	if err != nil {
		t.Fatal(err)
	}
	port := access.Port{Mgmt: "192.0.2.1", Interface: "Eth1/1", Up: true, VLAN: 100, ObservedAt: now, RoleObservedAt: now, Peers: []access.Peer{{Kind: access.PeerAP, Name: "AP-1"}}}
	for _, id := range []string{"single", "empty", "failed", "reused", "mismatch", "skew"} {
		t.Run(id, func(t *testing.T) {
			m := seed
			m.Locations = slices.Clone(seed.Locations)
			for i := range m.Locations {
				m.Locations[i].ObservationID = store.ObservationID(id, m.Receipt.DeviceKey(), 0)
			}
			devices := []store.Member{m}
			if id != "single" {
				dev := device.Device{ID: "ac2", Mgmt: netip.MustParseAddr("192.0.2.3"), Platform: h3c.Platform}
				peer := store.Member{Device: dev}
				if id == "failed" {
					peer.Receipt = cache.Receipt{Device: dev, Failure: "unreachable"}
				} else {
					// The second controller never reports this client. Only a fresh,
					// verified empty table can rule out a second association.
					output := capture.Output{Command: h3c.CommandClients, Raw: "Total number of clients: 0\n", RecordedAt: now}
					source := cache.SourceCollected
					switch id {
					case "reused":
						source = cache.SourceReused
						output.RecordedAt = now.Add(-time.Minute)
					case "skew":
						output.RecordedAt = now.Add(-31 * time.Minute)
					case "mismatch":
						output.Identity = cache.IdentityMismatch
					}
					peer.Capture = capture.Capture{Host: dev.Mgmt, Outputs: []capture.Output{output}}
					peer.Receipt = ops.Receipt(dev, h3c.New(h3c.Options{}), []evidence.Dimension{wireless.DimensionClients}, peer.Capture, source, nil)
				}
				devices = append(devices, peer)
			}
			if err := store.Publish(t.Context(), root, "lab", store.Collection{ID: id, Module: "wireless", Started: now, Finished: now, Devices: devices}); err != nil {
				t.Fatal(err)
			}
			route := pathReport{SWTele: &telemetry.CollectionPath{CollectionID: "sw", Members: []telemetry.PathMember{{DeviceKey: "leaf", Management: port.Mgmt, Evidence: []string{"obs"}}}}}
			route.SWTele.Trace.From = access.Location{Confidence: access.Exact, MAC: mac, Access: []access.Port{port}}
			doc := newOutcome("path")
			q := pathRequest{Source: "192.0.2.10", Destination: "192.0.2.11"}
			if err := route.associations(t.Context(), filepath.Join(root, "lab.sqlite"), q, pathCollection{ID: id}, doc, nil); err != nil {
				t.Fatal(err)
			}
			route.join(q, doc)
			want := 0
			if id == "single" || id == "empty" {
				want = 1
			}
			if len(route.Junctions) != want || route.verifiedWireless[0] != (want == 1) || completeControllers(route.Wireless[0]) != (want == 1) {
				t.Errorf("unexpected wireless junction count %d", len(route.Junctions))
			}
		})
	}
}
