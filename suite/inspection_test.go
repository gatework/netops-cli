package suite

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	native "github.com/gatework/netops-cli/internal/netops"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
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

// The CLI and operator read the same managed profile and stored evidence.
// A 60-minute interface or clock observation is still fresh at the defaults,
// but a 60-minute access session is not.
func TestInspectionManagedFreshness(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWORK_HOME", root)
	t.Setenv("GATEWORK_ENVIRONMENT", "lab")
	t.Setenv("GATEWORK_MODULE", "netops")
	dir := filepath.Join(root, "environments", "lab", "config")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "gatework.yml"), "layout_version: 4\ndefault_environment: lab\n")
	write(filepath.Join(dir, "inventory.yml"), "devices: []\n")
	settings := filepath.Join(dir, "environment.yml")
	const inventory = "inventory: inventory.yml\n"
	write(settings, inventory)
	ctx := t.Context()
	layout, name, _, _, err := databaseProfile(ctx, "lab")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-time.Hour)
	cfg := portSample{"b1", "baseline", "running-config", inspectionConfig, "configuration", at}
	ntp := portSample{"time", "swtele", "show ntp status", ntpSync, swtele.DimNTP, at}
	auth := portSample{"sessions", "swtele", "show authentication sessions", sessionHeader + sessionAuth, swtele.DimAccessSessions, at}
	port := portTelemetry(at, "s1", portUp)
	for _, batch := range []store.Collection{cfg.collection(), ntp.collection(), auth.collection(), port} {
		if err := store.Publish(ctx, layout.DatabaseTarget(name), name, batch); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ name, settings, portStatus, sessionStatus, portGap string }{
		{"default", "", "ok", "partial", ""},
		{"explicit fast", "freshness: {fast: 90m}\n", "ok", "ok", ""},
		{"tight runtime", "freshness: {runtime: 45m}\n", "partial", "partial", "swtele.stale_evidence"},
		{"tight configuration", "freshness: {running_config: 45m}\n", "partial", "partial", "baseline.stale_evidence"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write(settings, inventory+tc.settings)
			args := input{"environment": "lab", "port": "Gi1/0/1", "device_key": port.Devices[0].Receipt.DeviceKey(), "configuration_id": "b1", "runtime_id": "s1"}
			for _, in := range []input{args, currentPortArgs(args)} {
				got := callPortCheck(t, in)
				if got.Status != tc.portStatus || (tc.portGap != "" && (len(got.Issues) != 1 || got.Issues[0].Code != tc.portGap)) {
					t.Errorf("port %s: %+v", got.Result.Selection, got)
				}
				if in["current"] != true {
					in["runtime_id"] = "sessions"
				}
				if doc := inspectFixture(t, "access", in); doc["status"] != tc.sessionStatus {
					t.Errorf("access: %+v", doc)
				}
				if in["current"] != true {
					in["runtime_id"] = "time"
				}
				delete(in, "port")
				if doc := inspectFixture(t, "clock", in); doc["status"] != tc.portStatus {
					t.Errorf("clock: %+v", doc)
				}
			}
		})
	}
}

func TestInspectionObjectSelector(t *testing.T) {
	at := time.Now().UTC().Add(-time.Minute)
	cfg := portSample{"b1", "baseline", "running-config", inspectionConfig, "configuration", at}
	access := portSample{"sessions", "swtele", "show authentication sessions", sessionHeader + sessionAuth, swtele.DimAccessSessions, at}
	args := publishPortSamples(t, cfg.collection(), access.collection(), portTelemetry(at, "s1", portUp))
	for _, spec := range inspections {
		t.Run(spec.name, func(t *testing.T) {
			op := spec.operation()
			_, declared := op.InputSchema["properties"].(input)["object_key"]
			if !spec.supportsObject() {
				if declared || spec.declaration().Flag("object-key") != nil {
					t.Fatal("cannot advertise an unavailable selector")
				}
				return
			}
			if !declared || spec.declaration().Flag("object-key") == nil {
				t.Fatal("missing object selector")
			}
			named := maps.Clone(args)
			if spec.name == "access" {
				named["runtime_id"] = "sessions"
			}
			want := inspectFixture(t, spec.name, named)
			if want["status"] != "ok" {
				t.Fatalf("unexpected name lookup %v", want)
			}
			configuration := want["result"].(input)["configuration"].(input)
			key := property(configuration, "object_key")
			pinned := maps.Clone(named)
			delete(pinned, "port")
			pinned["object_key"] = key
			got := inspectFixture(t, spec.name, pinned)
			if !reflect.DeepEqual(got["result"], want["result"]) || !reflect.DeepEqual(got["evidence"], want["evidence"]) || got["status"] != "ok" {
				t.Fatalf("object lookup differs from exact port lookup: %v", got)
			}
			argv, err := op.CommandLine(pinned)
			if err != nil {
				t.Fatal(err)
			}
			var out, diag bytes.Buffer
			cli := native.Runtime{Extend: Register, Out: &out, Err: &diag}
			code := cli.Run(t.Context(), argv[1:])
			var actual input
			if err := json.Unmarshal(out.Bytes(), &actual); code != 0 || err != nil || !reflect.DeepEqual(actual["result"], want["result"]) {
				t.Fatalf("CLI failed: %d %v %s %s", code, err, &out, &diag)
			}
			for _, secret := range []string{"GigabitEthernet1/0/1", "Gi1/0/1", "private.example", "0200.0000."} {
				if strings.Contains(out.String()+diag.String(), secret) {
					t.Fatal("private port or observation leaked")
				}
			}
			bound, err := lookup(ForEnvironment("lab", ""), op.ID)
			if err != nil {
				t.Fatal(err)
			}
			if doc, err := bound.Invoke(t.Context(), pinned); err == nil || doc != nil {
				t.Fatalf("accepted environment override: %v %v", doc, err)
			}
			local := maps.Clone(pinned)
			delete(local, "environment")
			if doc, err := bound.Invoke(t.Context(), local); err != nil || doc["status"] != "ok" {
				t.Fatalf("bound lookup failed %v %v", doc, err)
			}
			for _, tc := range []struct {
				name string
				edit func(input)
			}{
				{"both selectors", func(in input) { in["port"] = "Gi1/0/1" }},
				{"no selector", func(in input) { delete(in, "object_key") }},
				{"malformed", func(in input) { in["object_key"] = "bad" }},
				{"missing runtime", func(in input) { delete(in, "runtime_id") }},
				{"missing configuration", func(in input) { delete(in, "configuration_id") }},
				{"unfixed", func(in input) { delete(in, "runtime_id"); delete(in, "configuration_id"); in["current"] = true }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					in := maps.Clone(pinned)
					tc.edit(in)
					if _, err := op.Invoke(t.Context(), in); !errors.Is(err, operator.ErrArguments) {
						t.Fatalf("invalid selector: %v", err)
					}
				})
			}
			pinned["object_key"] = strings.Repeat("a", 64)
			gap := inspectFixture(t, spec.name, pinned)
			if gap["status"] != "partial" || gap["result"].(input)["runtime"] != nil || gap["result"].(input)["next_step"] != "verify_interface_mapping" {
				t.Fatalf("unknown object could reach runtime %v", gap)
			}
		})
	}
}

func TestObjectInspectionRequiresNewerRuntime(t *testing.T) {
	if !portSpec.supportsObject() {
		t.Skip("linked Baseline lacks object lookup")
	}
	at := time.Now().UTC().Add(-time.Minute)
	args := publishPortSamples(t, portConfiguration(at, "no shutdown"), portTelemetry(at.Add(-time.Second), "s1", portUp))
	config := callPortCheck(t, args).Result.Configuration
	delete(args, "port")
	args["object_key"] = config.ObjectKey
	got := callPortCheck(t, args)
	if got.Status != "partial" || got.Result.LinkObservation != "unknown" || got.Result.NextStep != "align_observations" {
		t.Fatalf("runtime predates fixed configuration %+v", got)
	}
}
