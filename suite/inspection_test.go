package suite

import (
	"bytes"
	"encoding/json"
	"maps"
	"testing"
	"time"

	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/swtele"
)

const (
	inspectionConfig = "hostname sw\n!\ninterface GigabitEthernet1/0/1\n switchport mode access\n no shutdown\n authentication port-control auto\n dot1x pae authenticator\n mab\n!\ndot1x system-auth-control\nntp server 192.0.2.2\nend\n"
	ntpSync          = "Clock is synchronized, stratum 2, reference is 192.0.2.2\nclock offset is -0.125 msec, root delay is 0.3 msec\n"
	sessionHeader    = "Interface MAC Address Method Domain Status Session ID\n"
	sessionAuth      = "Gi1/0/1 0200.0000.0001 dot1x DATA Authz Success 000000000000000000000001\n"
)

func inspectFixture(t *testing.T, name string, args input) input {
	t.Helper()
	for _, spec := range inspections {
		if spec.name != name {
			continue
		}
		op := spec.operation()
		reg, err := operator.NewRegistry([]operator.Operation{op})
		if err != nil {
			t.Fatal(err)
		}
		doc, err := reg.Call(t.Context(), op.ID, args, nil)
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		for _, token := range []string{"192.0.2.", "private.example", "hostname sw", "ntp server", "0200.0000.", "000000000000000000000001", "Authz Success", "show authentication", "clock offset is"} {
			if bytes.Contains(b, []byte(token)) {
				t.Fatalf("private content in %s", op.ID)
			}
		}
		if err = json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		r := doc["result"].(input)
		if r["service_recovery"] != "not_verified" || r["device_key"] != args["device_key"] || r["next_step"] == "" {
			t.Fatalf("invalid result %s", b)
		}
		return doc
	}
	t.Fatalf("unknown inspection %s", name)
	return nil
}

func TestInspectionDimensionSelection(t *testing.T) {
	at := time.Now().UTC().Add(-time.Minute)
	cfg := portSample{"b1", "baseline", "running-config", inspectionConfig, "configuration", at}
	ntp := portSample{"time", "swtele", "show ntp status", ntpSync, swtele.DimNTP, at}
	access := portSample{"sessions", "swtele", "show authentication sessions", sessionHeader + sessionAuth, swtele.DimAccessSessions, at}
	args := publishPortSamples(t, cfg.collection(), ntp.collection(), access.collection(), portTelemetry(at.Add(time.Second), "s1", portUp))
	for _, tc := range []struct{ name, id, field string }{{"access", "sessions", "method_comparison"}, {"clock", "time", "source_comparison"}} {
		pinned := maps.Clone(args)
		pinned["runtime_id"] = tc.id
		if tc.name == "clock" {
			delete(pinned, "port")
		}
		for _, in := range []input{pinned, currentPortArgs(pinned)} {
			doc := inspectFixture(t, tc.name, in)
			r := doc["result"].(input)
			if doc["status"] != "ok" || r[tc.field] != "matched" || r["runtime_id"] != tc.id || len(doc["evidence"].([]any)) != 2 {
				t.Fatalf("wrong join %+v", doc)
			}
		}
	}
}

func TestClockEvidence(t *testing.T) {
	for _, tc := range []struct{ name, command, raw, status, state, source string }{
		{"mismatch", "show ntp status", "Clock is synchronized, stratum 3, reference is 192.0.2.3", "findings", "synchronized", "mismatch"},
		{"unsynchronized", "show ntp status", "Clock is unsynchronized, stratum 16, no reference clock", "findings", "unsynchronized", "unknown"},
		{"conflict", "show ntp status", ntpSync + ntpSync, "partial", "unknown", "unknown"},
		{"association alone", "show ntp associations", "address ref clock st when poll reach delay offset disp\n*~192.0.2.2 192.0.2.1 1 4 64 377 0.2 -1.3 0.4", "partial", "unknown", "unknown"},
		{"unresolved", "show ntp status", ntpSync, "partial", "synchronized", "unknown"},
		{"skew", "show ntp status", ntpSync, "partial", "unknown", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := time.Now().UTC().Add(-time.Minute)
			cfg := portSample{"b1", "baseline", "running-config", inspectionConfig, "configuration", at}
			if tc.name == "unresolved" {
				cfg.raw = "hostname sw\nntp server private.example\nend\n"
			}
			if tc.name == "skew" {
				cfg.at = at.Add(-6 * time.Minute)
			}
			n := portSample{"s1", "swtele", tc.command, tc.raw, swtele.DimNTP, at}
			args := publishPortSamples(t, cfg.collection(), n.collection())
			delete(args, "port")
			doc := inspectFixture(t, "clock", args)
			r := doc["result"].(input)
			if doc["status"] != tc.status || r["sync_observation"] != tc.state || r["source_comparison"] != tc.source {
				t.Fatalf("unexpected clock result %+v", doc)
			}
		})
	}
}

func TestAccessEvidence(t *testing.T) {
	for _, tc := range []struct{ name, row, status, auth, method string }{
		{"other port", "Gi1/0/2 0200.0000.0001 dot1x DATA Authz Success 000000000000000000000001", "partial", "unknown", "unknown"},
		{"authentication only", "Gi1/0/1 0200.0000.0001 dot1x DATA Authc Success 000000000000000000000001", "partial", "unknown", "unknown"},
		{"failed", "Gi1/0/1 0200.0000.0001 dot1x DATA Authz Failed 000000000000000000000001", "findings", "failed", "unknown"},
		{"mixed", sessionAuth + "Gi1/0/1 0200.0000.0002 mab VOICE Authc Failed 000000000000000000000002", "findings", "mixed", "matched"},
		{"malformed", sessionAuth + "invalid", "partial", "unknown", "unknown"},
		{"mismatch", sessionAuth, "findings", "authorized", "mismatch"},
		{"absent", "", "partial", "unknown", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := time.Now().UTC().Add(-time.Minute)
			cfg := portSample{"b1", "baseline", "running-config", inspectionConfig, "configuration", at}
			if tc.name == "mismatch" {
				cfg.raw = "hostname sw\n!\ninterface GigabitEthernet1/0/1\n switchport mode access\n no shutdown\n authentication port-control force-unauthorized\n!\ndot1x system-auth-control\nend\n"
			}
			a := portSample{"s1", "swtele", "show authentication sessions", sessionHeader + tc.row, swtele.DimAccessSessions, at}
			args := publishPortSamples(t, cfg.collection(), a.collection())
			doc := inspectFixture(t, "access", args)
			r := doc["result"].(input)
			if doc["status"] != tc.status || r["authorization_observation"] != tc.auth || r["method_comparison"] != tc.method {
				t.Fatalf("unexpected authorization result %+v", doc)
			}
		})
	}
}

func TestUplinkExplicitClearDespiteGrowingCounters(t *testing.T) {
	a, b := uplinkFixtures()
	b.errors += "\n  Last clearing of \"show interface\" counters 00:00:10"
	args := publishUplink(t, a, b)
	requireUplinkGap(t, args, "counter_reset")
}
