package suite

import (
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
)

func endpointWindowFixture(t *testing.T) (root string, original endpointReport, args input) {
	t.Helper()
	root = diagnosisRoot(t)
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	publishStation(t.Context(), t, root, "old-a", "AP1", at)
	publishStation(t.Context(), t, root, "old-b", "AP2", at.Add(59*time.Minute))
	doc, err := invokeEndpoint(t.Context(), input{"target": "192.0.2.10", "environment": "lab", "from": at.Format(time.RFC3339), "until": at.Add(10 * time.Minute).Format(time.RFC3339), "vlan": 100, "select": []string{"site=hq"}, "exclude": []string{"id=other"}})
	if err != nil {
		t.Fatal(err)
	}
	r := doc["result"].(endpointReport)
	if len(r.Incident) != 1 || len(r.Handoffs) != 2 || r.Handoffs[0].Mode != "incident" {
		t.Fatal("missing actions", r.Handoffs)
	}
	action := doc["next_actions"].([]input)[r.Handoffs[0].Action]
	return root, r, action["arguments"].(input)
}

func TestEndpointRecheckBindsIncidentAndPeer(t *testing.T) {
	root, old, args := endpointWindowFixture(t)
	// Later discovery inside the old window and a new current publication
	// must not alter either side of the handoff.
	publishStation(t.Context(), t, root, "late", "AP3", old.From.Add(time.Minute))
	publishStation(t.Context(), t, root, "new", "AP4", time.Now().UTC().Add(-time.Second))
	doc, err := invokeEndpoint(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	r := doc["result"].(endpointReport)
	if r.Current != nil || r.Incident != nil || r.Verification.Status != "matched" ||
		!r.From.Equal(old.From) || !r.Until.Equal(old.Until) || !reflect.DeepEqual(r.Replay, &old.Incident[0]) ||
		len(doc["next_actions"].([]input)) != 0 || slices.Contains(doc["evidence"].([]string), "new") {
		t.Fatalf("handoff changed: %+v %+v", r.Verification, r.Replay)
	}
	if _, err := invokeEndpoint(endpointOperation().WithDeviceAuthorization(t.Context(), func(string, device.Device) bool { return true }), args); err == nil {
		t.Fatal("reference bypassed scope requirement")
	}
}

func TestEndpointRecheckMismatch(t *testing.T) {
	_, _, args := endpointWindowFixture(t)
	q, err := parseEndpoint(args, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		status string
		edit   func(*endpointTicket)
	}{
		{"changed", func(r *endpointTicket) { r.Expected = endpointDigest([]byte("other")) }},
		{"rules_changed", func(r *endpointTicket) { r.Rules = "obsolete" }},
		{"unavailable", func(r *endpointTicket) { r.Peer = []string{"wireless=rotated"} }},
		{"unavailable", func(r *endpointTicket) { r.Pins = []string{"wireless=rotated"} }},
		{"changed", func(r *endpointTicket) { r.Selection = []string{"wireless.window_truncated"} }},
	} {
		r := *q.recheck
		tc.edit(&r)
		a := maps.Clone(args)
		a["recheck"] = r.encode()
		doc, err := invokeEndpoint(t.Context(), a)
		if err != nil {
			t.Fatal(err)
		}
		report := doc["result"].(endpointReport)
		if doc["status"] != "partial" || report.Verification.Status != tc.status || !slices.Contains(report.Replay.Gaps, "recheck_"+tc.status) || report.Replay.Service != "not_verified" {
			t.Fatalf("wanted %s got %+v", tc.status, report)
		}
	}
}

func TestEndpointRecheckRejectsInvalidReferences(t *testing.T) {
	_, _, args := endpointWindowFixture(t)
	now := time.Now()
	q, err := parseEndpoint(args, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"environment", "target", "gateway", "select", "from", "collection", "vrf"} {
		raw := maps.Clone(args)
		raw[field] = "other"
		if _, err := parseEndpoint(raw, now); err == nil {
			t.Fatalf("accepted override %s", field)
		}
	}
	for _, edit := range []func(*endpointTicket){
		func(r *endpointTicket) { r.AsOf = now.Add(time.Hour) },
		func(r *endpointTicket) { r.Selection = []string{"fabric.fake"} },
		func(r *endpointTicket) { r.Mode = "other" },
		func(r *endpointTicket) { r.Pins = nil },
		func(r *endpointTicket) { r.Query = nil; r.Mode = "current"; r.Peer = nil },
		func(r *endpointTicket) { r.Peer = []string{"wrong=src"} },
		func(r *endpointTicket) { r.Query["recheck"] = "recursive" },
		func(r *endpointTicket) { r.Query["environment"] = "other" },
		func(r *endpointTicket) { r.Query["collection"] = []string{"swtele=any"} },
		func(r *endpointTicket) { r.Query["select"] = []string{strings.Repeat("x", maxEndpointRef)} },
	} {
		r := *q.recheck
		r.Query = maps.Clone(r.Query)
		edit(&r)
		raw := maps.Clone(args)
		raw["recheck"] = r.encode()
		if _, err := parseEndpoint(raw, now); err == nil {
			t.Fatal("accepted malformed reference")
		}
	}
}

func TestEndpointLocalControllerPolicy(t *testing.T) {
	for _, tc := range []struct {
		gap, controller, port string
		valid                 bool
	}{
		{"wireless.uplink_unverified", "ac", "", true},
		{"wireless.forwarding_mode_unverified", "ac", "", true},
		{"wireless.controller_forwarding", "ac", "", true},
		{"wireless.endpoint_identity_conflict", "ac", "", false},
		{"wireless.multiple_associations", "ac", "", false},
		{"wireless.uplink_unverified", "other", "", false},
		{"wireless.uplink_unverified", "ac", "Eth1", false},
	} {
		s := endpointSample{Configuration: "unknown", Runtime: "unknown", Service: "not_verified", Gaps: []string{tc.gap},
			Observations: []endpointFact{
				{Usable: true, Step: DiagnosticStep{Module: "wireless", Kind: "association", DeviceKey: "ac", MAC: "02:00:00:00:00:71", ObservationID: "station", Basis: "observed"}},
				{Usable: true, Step: DiagnosticStep{Module: "baseline", Kind: "device_policy", DeviceKey: tc.controller, Interface: tc.port, ObservationID: "policy", Code: "nac.domain.fail"}},
			}}
		s.validateDependencies()
		s.conclude()
		if (s.Configuration == "anomaly") != tc.valid || s.Runtime == "anomaly" || s.Service != "not_verified" {
			t.Fatalf("%+v: %+v", tc, s)
		}
	}
}
