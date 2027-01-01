package suite

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	op "github.com/gatework/netops/v2/operator"
	trace "github.com/gatework/swtele/path"

	fabric "github.com/gatework/fabric/operator"
	"github.com/gatework/swtele"
	access "github.com/gatework/swtele/locate"
	telemetry "github.com/gatework/swtele/operator"
	"github.com/gatework/wireless"
)

func TestPathJunctionRequiresConsistentObservations(t *testing.T) {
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
	port := access.Port{Mgmt: "192.0.2.1", Interface: "Eth1/1", Up: true, VLAN: 20, ObservedAt: now, RoleObservedAt: now, Peers: []access.Peer{{Kind: access.PeerAP, Name: "AP-1", ChassisMAC: swtele.MAC{2, 1}}}}
	location := access.Location{Confidence: access.Exact, MAC: mac, Access: []access.Port{port}, Bindings: []access.Binding{{VRF: "blue"}}}
	end := fabric.PathEnd{Switch: "leaf", MAC: "0011.2233.4455", Port: "Ethernet1/1", VLAN: 20, VRF: "blue"}
	member := fabric.PathMember{DeviceKey: "leaf-key", Name: "leaf", Management: port.Mgmt, FirstObservedAt: now.Add(-time.Minute), ObservedAt: now, Evidence: []string{"obs-leaf"}}
	report := pathReport{SWTele: &telemetry.CollectionPath{CollectionID: "wired", Members: []telemetry.PathMember{{DeviceKey: "leaf-key", Management: port.Mgmt, Evidence: []string{"obs-fdb"}}}}, Fabric: &fabric.CollectionPath{CollectionID: "overlay", Members: []fabric.PathMember{member}}}
	association := wireless.AssociationReport{Subject: mac.String(), CollectionID: "ac", Controllers: []wireless.AssociationController{{DeviceKey: "controller", Status: evidence.StatusComplete, ObservedAt: now}}, Candidates: []wireless.AssociationCandidate{{ObservationID: "obs-ac", ObservedAt: now, AP: "AP-1", Attachment: wireless.AssociationAttachment{MAC: wireless.MAC{2, 1}, ObservedAt: now, ObservationID: "obs-ap", Forwarding: wireless.ForwardAtAP}, Stations: []wireless.AssociatedStation{{MAC: station, VLAN: 20}}}}}
	doc := newOutcome("path")
	report.joinFabric(mac.String(), location, end, doc)
	if !report.joinWireless(association, location) || len(report.Junctions) != 2 || report.Junctions[0].VRF != "blue" || report.Junctions[1].SourceCollection != "ac" {
		t.Fatalf("matching observations: %+v / %v", report.Junctions, doc.issues)
	}
	report.Junctions = nil
	report.Fabric.Members[0].FirstObservedAt = now.Add(-time.Hour)
	report.joinFabric(mac.String(), location, end, doc)
	report.Fabric.Members[0] = member
	end.VRF = "red"
	report.joinFabric(mac.String(), location, end, doc)
	end.VRF = ""
	location.Bindings = nil
	report.joinFabric(mac.String(), location, end, doc)
	if len(report.Junctions) != 0 || doc.status != "partial" {
		t.Fatalf("contradictory observations were joined: %+v", report)
	}
	missing := association
	missing.Controllers = nil
	if report.joinWireless(missing, location) {
		t.Fatal("absent controller evidence accepted")
	}
	for _, peer := range []wireless.AssociationController{
		{Status: evidence.StatusComplete, ObservedAt: now, ClientGap: "private_receipt_unavailable"},
		{Status: evidence.StatusComplete},
		{Status: evidence.StatusComplete, ObservedAt: now.Add(31 * time.Minute)},
	} {
		incomplete := association
		incomplete.Controllers = []wireless.AssociationController{association.Controllers[0], peer}
		if completeControllers(incomplete) || report.joinWireless(incomplete, location) {
			t.Fatalf("incomplete peer established a path: %+v", peer)
		}
	}
	location.Access[0].Peers = append(location.Access[0].Peers, access.Peer{Kind: access.PeerAP, Name: "AP-2"})
	if report.joinWireless(association, location) {
		t.Fatal("nonunique advertised AP accepted")
	}
}

func TestRouteStepsMatchAgentWireSchema(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	ip := netip.MustParseAddr("2001:db8::1")
	next := swtele.NextHop{Action: "forward", Address: ip, Metric: swtele.Some(uint64(0)), Preference: swtele.Some(uint64(100))}
	step := trace.RouteStep{Device: "edge", Mgmt: ip, VRF: "blue", Lookup: ip, Prefix: netip.MustParsePrefix("2001:db8::/64"), Source: "fib", ObservedAt: now, NextHop: next}
	rib := step
	rib.Source = "rib"
	raw := pathReport{Source: ip.String(), Destination: "2001:db8::8", Collections: []pathCollection{}, Junctions: []pathJunction{}, SWTele: &telemetry.CollectionPath{CollectionID: "examined", Trace: trace.Result{Routes: []trace.RouteBranch{{Steps: []trace.RouteStep{step}, Delivered: true}, {Steps: []trace.RouteStep{rib}, Stop: trace.RouteStop{Reason: "no forwarding adjacency"}}}}}}
	raw.Segments = raw.segments()
	if len(raw.Segments) != 3 || raw.Segments[0].Basis != "observed" || raw.Segments[1].Basis != "inferred" || raw.Segments[2].Basis != "missing" {
		t.Fatalf("branch evidence: %+v", raw.Segments)
	}
	operation := pathOperation()
	operation.Invoke = func(context.Context, input) (input, error) {
		doc := newOutcome("path").document()
		doc["result"] = raw
		return doc, nil
	}
	reg, err := op.NewRegistry([]op.Operation{operation})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = reg.Call(t.Context(), operation.ID, input{"source": raw.Source, "destination": raw.Destination}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestCurrentPathRejectsFutureObservations(t *testing.T) {
	t.Parallel()
	for _, part := range []string{"finished", "observed", "until"} {
		t.Run(part, func(t *testing.T) {
			t.Parallel()
			doc := newOutcome("path")
			now := doc.generated
			r := pathReport{Collections: []pathCollection{{Module: "fabric", ID: "run", Finished: now}}, Segments: []pathSegment{{Module: "fabric", Collection: "run", ObservedAt: now, ObservedUntil: now}}}
			future := now.Add(time.Nanosecond)
			switch part {
			case "finished":
				r.Collections[0].Finished = future
			case "observed":
				r.Segments[0].ObservedAt = future
			case "until":
				r.Segments[0].ObservedUntil = future
			}
			r.checkFreshness(doc, time.Hour, input{})
			if doc.status != "partial" || len(doc.issues) != 1 || doc.issues[0]["code"] != "fabric.time_unverified" {
				t.Fatal(doc.status, doc.issues)
			}
		})
	}
}
