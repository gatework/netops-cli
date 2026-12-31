package suite

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	store "github.com/gatework/netops/v2/store/environment"
	access "github.com/gatework/swtele/locate"
	telemetry "github.com/gatework/swtele/operator"
)

func TestEndpointClosestIncident(t *testing.T) {
	at := time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)
	run := func(module, id string, minute int) store.ObservedRun {
		return store.ObservedRun{Module: module, ID: id, ObservedAt: at.Add(time.Duration(minute) * time.Minute)}
	}
	for _, tc := range []struct {
		name      string
		one, two  int
		want      string
		ambiguous bool
	}{
		{"later", 4, 1, "two", false},
		{"earlier", 2, -1, "two", false},
		{"equidistant", 2, -2, "", true},
		{"same clock", 1, 1, "", true},
		{"outside window", -6, 6, "", false},
		{"boundary", 5, -6, "one", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runs := []store.ObservedRun{run("swtele", "edge", 0), run("wireless", "one", tc.one), run("wireless", "two", tc.two)}
			groups := groupEndpointRuns(runs)
			i := slices.IndexFunc(groups, func(g endpointGroup) bool { return g.refs["swtele"].ID == "edge" })
			if i < 0 || groups[i].refs["wireless"].ID != tc.want || slices.Contains(groups[i].gaps, "swtele.ambiguous_window_match") != tc.ambiguous {
				t.Fatalf("unexpected incident groups: %+v", groups)
			}
			if tc.want == "" && len(groups) != 3 || tc.want != "" && len(groups) != 2 {
				t.Fatalf("lost or merged a batch: %+v", groups)
			}
		})
	}
}

func TestEndpointWirelessDependencyWindow(t *testing.T) {
	from := time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)
	at, before := from.Add(time.Minute), from.Add(-time.Minute)
	clock := endpointClock{mode: "incident", from: from, until: from.Add(5 * time.Minute)}
	clock.asOf = clock.until
	for _, tc := range []struct {
		name                  string
		association, identity time.Time
		ap                    string
		joined                bool
	}{
		{"verified", at, at, "AP1", true},
		{"AP outside", at, before, "AP1", false},
		{"association outside", before, at, "AP1", false},
		{"different AP", at, at, "AP2", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := endpointAccess{Steps: []DiagnosticStep{
				{Module: "wireless", Kind: "association", Basis: "observed", DeviceKey: "ac", AP: "AP1", ObservedAt: tc.association},
				{Module: "wireless", Kind: "ap_identity", Basis: "observed", DeviceKey: "ac", AP: tc.ap, ObservedAt: tc.identity},
				{Module: "swtele", Kind: "access", Basis: "observed", DeviceKey: "edge", Interface: "Eth1", ObservedAt: at},
				{Module: "swtele", Kind: "ap_uplink", Basis: "observed", Code: "station_mac_vlan_and_advertised_ap", AP: "AP1", DeviceKey: "edge", Interface: "Eth1", ObservedAt: at},
				{Module: "swtele", Kind: "port_state", Basis: "observed", Code: "up", DeviceKey: "edge", Interface: "Eth1", ObservedAt: at},
				{Module: "swtele", Kind: "uplink", Basis: "observed", Code: "down", DeviceKey: "edge", Interface: "Eth2", ObservedAt: at},
				{Module: "baseline", Kind: "device_policy", Basis: "inferred", Code: "access.fail", DeviceKey: "edge", Interface: "Eth1", ObservedAt: at},
			}}
			l := telemetry.CollectionLocation{AccessDeviceID: "edge", Location: access.Location{Confidence: access.Exact, Access: []access.Port{{Interface: "Eth1"}}}}
			q, task := endpointQuery{}, newOutcome("diagnose.endpoint")
			s := endpointSample{Runtime: "unknown", Configuration: "unknown"}
			q.accessFacts(&s, task, l, d, clock)
			s.checkIdentity()
			s.validateDependencies()
			s.conclude()
			s.bindPort(l)
			for _, f := range s.Observations {
				switch f.Step.Kind {
				case "port_state":
					if !f.Usable {
						t.Error("lost independent port state")
					}
				case "ap_uplink", "access", "uplink", "device_policy":
					if f.Usable != tc.joined {
						t.Errorf("unexpected dependency: %+v", f)
					}
				}
			}
			if (s.External != nil) != tc.joined || (s.Configuration == "anomaly") != tc.joined || (s.Runtime == "anomaly") != tc.joined || slices.Contains(s.Gaps, "wireless.uplink_unverified") == tc.joined {
				t.Fatalf("unexpected conclusions: %+v", s)
			}
		})
	}
}

func TestEndpointExternalEnvironment(t *testing.T) {
	r := endpointReport{Environment: "lab", From: time.Unix(100, 1).UTC(), Until: time.Unix(106, 0).UTC(),
		Incident: []endpointSample{{External: &endpointPort{Device: "edge", Port: "Eth1"}}}}
	var buf bytes.Buffer
	if err := renderEndpoint(&buf, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "GATEWORK_ENVIRONMENT='lab' net-mcp diagnose port --device 'edge' --port 'Eth1' --from 101 --till 105") || !strings.Contains(buf.String(), "NET_MCP_CONFIG") {
		t.Fatal(buf.String())
	}
}
