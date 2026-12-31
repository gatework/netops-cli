package suite

import (
	"bytes"
	"net/netip"
	"slices"
	"testing"
	"time"

	fabricop "github.com/gatework/fabric/operator"
	"github.com/gatework/netops/v2/operator"
)

func TestEndpointWindowAndReplay(t *testing.T) {
	root := diagnosisRoot(t)
	now := time.Now().UTC().Truncate(time.Second)
	at := now.Add(-time.Hour * 72)
	publishStation(t.Context(), t, root, "incident", "AP1", at)
	publishStation(t.Context(), t, root, "current", "AP2", now.Add(-time.Minute))
	query := func(in input) endpointReport {
		t.Helper()
		in["target"] = "192.0.2.10"
		in["environment"] = "lab"
		doc, err := invokeEndpoint(t.Context(), in)
		if err != nil {
			t.Fatal(err)
		}
		r, ok := doc["result"].(endpointReport)
		if !ok {
			t.Fatal(doc)
		}
		return r
	}
	check := func(s *endpointSample, id, ap string) {
		t.Helper()
		if s == nil || len(s.Collections) != 1 || s.Collections[0].ID != id || s.Service != "not_verified" || !slices.ContainsFunc(s.Observations, func(f endpointFact) bool { return f.Step.AP == ap && f.Usable }) {
			t.Fatalf("missing %s: %+v", id, s)
		}
	}
	r := query(input{"from": at.Format(time.RFC3339), "until": at.Add(time.Minute).Format(time.RFC3339)})
	if len(r.Incident) != 1 {
		t.Fatal(r)
	}
	check(&r.Incident[0], "incident", "AP1")
	check(r.Current, "current", "AP2")
	var text bytes.Buffer
	if err := renderEndpoint(&text, r); err != nil || !bytes.Contains(text.Bytes(), []byte("业务未验证")) {
		t.Fatal(err, text.String())
	}
	r = query(input{"from": at.Add(-time.Hour).Format(time.RFC3339), "until": at.Format(time.RFC3339)})
	if len(r.Incident) != 1 || len(r.Incident[0].Collections) > 0 || len(r.Incident[0].Observations) > 0 {
		t.Fatal("right bound leaked", r)
	}
	check(r.Current, "current", "AP2")
	r = query(input{"collection": []string{"wireless=incident"}})
	check(r.Replay, "incident", "AP1")
	if r.Current != nil || r.Incident != nil {
		t.Fatal(r)
	}
	r = query(input{"collection": []string{"wireless=absent"}})
	if len(r.Replay.Collections) > 0 || r.Current != nil {
		t.Fatal(r)
	}
}

func TestEndpointGatewayScopeAndTime(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	c := endpointClock{mode: "current"}
	c.asOf, c.runtimeTTL, c.configTTL = now, 30*time.Minute, 48*time.Hour
	q := endpointQuery{gateway: "192.0.2.1", Source: "192.0.2.6"}
	ip, _ := netip.ParseAddr(q.Source)
	row := fabricop.FirstHopRow{DeviceKey: "a", Region: "west", VRF: "blue", VLAN: 100, Mode: "anycast", Address: q.gateway, Prefix: "192.0.2.1/24", ObservedAt: now, Status: "ok", SVIStatus: "ok", SVIObservedAt: now, VNIStatus: "ok", VNIObservedAt: now}
	for _, tc := range []struct {
		name, vrf, prefix string
		delay             time.Duration
		gap               string
	}{
		{"unrelated", "red", "203.0.113.1/24", 0, "fabric.subnet_unverified"},
		{"overlap", "red", "192.0.2.1/24", 0, "fabric.ambiguous_network"},
		{"skew", "blue", "192.0.2.1/24", 6 * time.Minute, "runtime_time_skew"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := row
			b.DeviceKey = "b"
			b.VRF = tc.vrf
			b.Prefix = tc.prefix
			b.Address = tc.prefix[:len(tc.prefix)-3]
			b.SVIStatus = "fail"
			b.SVIObservedAt = now.Add(-tc.delay)
			s := endpointSample{Runtime: "unknown", Configuration: "unknown"}
			q.fabricGateways(&s, "f", []fabricop.FirstHopRow{row, b}, ip, 100, c)
			q.assessGateways(&s)
			if !slices.Contains(s.Gaps, tc.gap) || s.Runtime == "anomaly" || len(s.Gateways) == 0 || !s.Gateways[0].Requested {
				t.Fatal(s)
			}
		})
	}
}

func TestEndpointFiltersDependentSteps(t *testing.T) {
	now := time.Now().UTC()
	s := endpointSample{Runtime: "unknown", Configuration: "unknown", Observations: []endpointFact{
		{Step: DiagnosticStep{Module: "wireless", Kind: "authorization", DeviceKey: "ac", Code: "vlan_conflict", ObservedAt: now}, Usable: true},
		{Step: DiagnosticStep{Module: "baseline", Kind: "device_policy", DeviceKey: "ac", Code: "access.fail", ObservedAt: now}, Usable: true},
	}}
	s.validateDependencies()
	s.conclude()
	if s.Runtime == "anomaly" || s.Configuration == "anomaly" {
		t.Fatal(s)
	}
}

func TestEndpointArgumentsAndAuthorization(t *testing.T) {
	for _, in := range []input{
		{"from": "2001-01-01T00:00:00Z"}, {"until": "2001-01-01T00:00:00Z"},
		{"vlan": 0}, {"vni": -1}, {"gateway": "ff02::1"}, {"gateway": "::1"},
		{"from": "2001-01-01T00:00:00Z", "until": "2001-01-01T00:00:00Z"},
		{"collection": []string{"swtele=a", "swtele=b"}},
	} {
		in["target"] = "192.0.2.10"
		if _, err := parseEndpoint(in, time.Now()); err == nil {
			t.Errorf("accepted %v", in)
		}
	}
	reg, err := operator.NewRegistry([]operator.Operation{endpointOperation()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = reg.Call(t.Context(), endpointID, input{"target": "192.0.2.10", "collect": true}, nil); err == nil {
		t.Fatal("allowed collection")
	}
}
