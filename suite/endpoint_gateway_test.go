package suite

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	fabricop "github.com/gatework/fabric/operator"
	access "github.com/gatework/swtele/locate"
	telemetry "github.com/gatework/swtele/operator"
)

func TestEndpointGatewayConfigurationScope(t *testing.T) {
	now := time.Now().UTC()
	c := endpointClock{mode: "current"}
	c.asOf, c.configTTL, c.runtime = now, 48*time.Hour, time.Hour
	vlan := FabricScope{Region: "west", VLAN: 100}
	vni := FabricScope{Region: "west", VNI: 50100}
	missing := fabricop.FirstHopRow{DeviceKey: "a", Region: "west", VRF: "blue", VLAN: 100, VNI: 50100,
		ObservedAt: now, Status: "fail", Reason: "missing_svi", SVIStatus: "fail", SVIObservedAt: now, VNIStatus: "fail", VNIObservedAt: now}
	drift := missing
	drift.Address, drift.Prefix, drift.Reason = "198.51.100.1", "198.51.100.1/24", "mismatch"
	same := drift
	same.Address, same.Prefix = "192.0.2.2", "192.0.2.2/24"
	undated := missing
	undated.ObservedAt = time.Time{}
	other := drift
	other.DeviceKey, other.VRF, other.Status = "b", "red", "ok"
	for _, tc := range []struct {
		name    string
		scope   FabricScope
		want    string
		rows    []fabricop.FirstHopRow
		gateway string
		gap     string
	}{
		{"missing", vlan, "anomaly", []fabricop.FirstHopRow{missing}, "192.0.2.1", "requested_gateway_unverified"},
		{"missing without request", vlan, "anomaly", []fabricop.FirstHopRow{missing}, "", "client_default_route_unverified"},
		{"drift", vni, "anomaly", []fabricop.FirstHopRow{drift}, "192.0.2.1", "fabric.subnet_unverified"},
		{"drift without request", vlan, "anomaly", []fabricop.FirstHopRow{drift}, "", "fabric.subnet_unverified"},
		{"same subnet wrong address", vlan, "anomaly", []fabricop.FirstHopRow{same}, "192.0.2.1", "requested_gateway_unverified"},
		{"undated", vlan, "unknown", []fabricop.FirstHopRow{undated}, "192.0.2.1", "fabric.time_unverified"},
		{"ambiguous", vlan, "unknown", []fabricop.FirstHopRow{missing, other}, "192.0.2.1", "fabric.ambiguous_network"},
		{"unrelated subnet", FabricScope{VLAN: 100}, "unknown", []fabricop.FirstHopRow{drift}, "", "fabric.subnet_unverified"},
		{"outside region", FabricScope{Region: "east", VLAN: 100}, "unknown", []fabricop.FirstHopRow{drift}, "", "gateway_unobserved"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := endpointQuery{gateway: tc.gateway}
			q.Source, q.SrcScope = "192.0.2.6", tc.scope
			s := endpointSample{Runtime: "unknown", Configuration: "unknown", Service: "not_verified"}
			q.fabricGateways(&s, "f", tc.rows, netip.MustParseAddr(q.Source), tc.scope.VLAN, c)
			q.assessGateways(&s)
			s.conclude()
			if s.Configuration != tc.want || s.Runtime != "unknown" || s.Service != "not_verified" || !slices.Contains(s.Gaps, tc.gap) {
				t.Fatal(s)
			}
			if tc.want == "anomaly" && (len(s.Gateways) != 1 || s.Gateways[0].Requested || s.Gateways[0].Address != tc.rows[0].Address) {
				t.Fatal(s.Gateways)
			}
		})
	}
}

func TestEndpointGatewayRequestedSurvivesTruncation(t *testing.T) {
	s := endpointSample{Runtime: "unknown", Configuration: "unknown"}
	q := endpointQuery{gateway: "192.0.2.1"}
	for range 24 {
		s.addGateway(gatewayCandidate{Module: "swtele"})
	}
	for _, key := range []string{"first", "second"} {
		s.addGateway(gatewayCandidate{Module: "fabric", Requested: true, Address: q.gateway, DeviceKey: key,
			Basis: "matching_subnet", Configuration: "fail", SVI: "fail"})
	}
	q.assessGateways(&s)
	if len(s.Gateways) != 24 || s.Gateways[0].DeviceKey != "first" || s.Gateways[1].DeviceKey != "second" ||
		!slices.Contains(s.Gaps, "gateway_candidates_truncated") || slices.Contains(s.Gaps, "requested_gateway_unverified") ||
		s.Runtime != "unknown" || s.Configuration != "unknown" {
		t.Fatal(s.Gaps, s.Configuration, s.Runtime, s.Gateways[:2])
	}
}

func TestEndpointGatewayDefaultVRF(t *testing.T) {
	now := time.Now().UTC()
	c := endpointClock{mode: "replay", asOf: now}
	l := telemetry.CollectionLocation{
		Members: []telemetry.PathMember{{Management: "sw", DeviceKey: "k", Evidence: []string{"arp"}, FirstObservedAt: now, ObservedAt: now}},
		Location: access.Location{Gateways: []access.Gateway{
			{Mgmt: "sw", Interface: "Vlan10", VLAN: 10},
			{Mgmt: "sw", Interface: "Vlan20", VLAN: 20, VRF: "blue"},
		}},
		GatewayVirtual: map[string]map[string]string{"sw/Vlan10": {"192.0.2.1": "vrrp"}},
	}
	for _, vrf := range []string{"default", ""} {
		q := endpointQuery{gateway: "192.0.2.1", SourceVRF: vrf}
		var s endpointSample
		q.switchGateways(&s, l, 0, c)
		q.assessGateways(&s)
		blue := slices.ContainsFunc(s.Gateways, func(g gatewayCandidate) bool { return g.VRF == "blue" })
		if blue != (vrf == "") || len(s.Gateways) == 0 || !s.Gateways[0].Requested || s.Gateways[0].Mode != "vrrp" {
			t.Fatalf("VRF %q: %+v", vrf, s)
		}
	}
}
