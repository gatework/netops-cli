package suite_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	native "github.com/gatework/netops-cli/internal/netops"
	"github.com/gatework/netops-cli/suite"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"
)

func TestEvidenceCommandParity(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GATEWORK_HOME", "")
	ctx := term.WithRequest(t.Context())
	dir := t.TempDir()
	t.Setenv("GATEWORK_DATA_HOME", dir)
	t.Setenv("GATEWORK_CONFIG_HOME", t.TempDir())
	t.Setenv("GATEWORK_ENVIRONMENT", "other")
	d := device.Device{ID: "leaf", Mgmt: netip.MustParseAddr("192.0.2.5"), Platform: "example"}
	member := environment.Member{Device: d, Receipt: cache.Receipt{Device: d, Source: cache.SourceUnavailable}}
	batch := environment.Collection{ID: "first", Module: "fabric", Devices: []environment.Member{member}}
	if err := environment.Publish(ctx, bootstrap.VersionedDir(dir), "lab", batch); err != nil {
		t.Fatal(err)
	}
	registry, err := operator.NewRegistry(suite.Operations())
	if err != nil {
		t.Fatal(err)
	}
	run := func(want int, argv ...string) []byte {
		t.Helper()
		var out, diag bytes.Buffer
		cli := native.Runtime{Extend: suite.Register, Out: &out, Err: &diag}
		if code := cli.Run(ctx, append(argv, "--environment", "lab", "--json")); code != want {
			t.Fatalf("%v returned %d: %s %s", argv, code, &diag, &out)
		}
		return out.Bytes()
	}
	op, _ := registry.Lookup("fabric.members")
	if !slices.Equal(op.Route, []string{"netops", "evidence", op.ID}) {
		t.Fatal(op.Route)
	}
	doc, err := registry.Call(ctx, op.ID, map[string]any{"environment": "lab", "collection_id": batch.ID}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(doc)
	got := run(0, "evidence", op.ID, "--collection-id", batch.ID)
	if err != nil || !bytes.Equal(bytes.TrimSpace(got), want) {
		t.Fatalf("inconsistent CLI %s vs %s", got, want)
	}
	run(0, "evidence", "fabric.collections", "--limit", "1")
	for _, action := range []string{"collect.preview", "object.resolve", "fact.list", "relation.list", "evidence.explain", "endpoint.attachments", "segment.inspect", "vpc.inspect", "evpn.route", "nve.peer", "risk.evaluate", "risk.list", "risk.compare", "diagnose", "change.preview"} {
		id := "fabric." + action
		op, ok := registry.Lookup(id)
		effect := "read"
		if action == "change.preview" {
			effect = "plan"
		}
		if !ok || op.Effect != effect || !slices.Equal(op.Route, []string{"netops", "evidence", id}) {
			t.Fatalf("missing read-only evidence route %s", id)
		}
	}
	// Exercise the CLI lookup and provider, including the safe response for
	// an existing pre-index batch. A read must not implicitly reproject it.
	key := filepath.Join(t.TempDir(), "identity")
	if err := os.WriteFile(key, bytes.Repeat([]byte{1}, 32), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWORK_IDENTITY_KEY_FILE", key)
	for _, args := range [][]string{
		{"fabric.object.resolve", "--allow-field", "ip", "--ip", "192.0.2.10"},
		{"fabric.object.resolve", "--allow-field", "hostname", "--name", "leaf"},
		{"fabric.object.resolve", "--allow-field", "mac", "--mac", "00:11:22:33:44:55"},
		{"fabric.fact.list", "--fields", "up,asn"},
		{"fabric.diagnose", "--scenario", "overlay"},
		{"fabric.collect.preview", "--subject-id", "subject", "--dimension", "configuration"},
		{"fabric.change.preview", "--source-id", "source", "--target-id", "target", "--vni", "10100", "--change", "vlan_vni_add"},
	} {
		argv := append([]string{"evidence"}, args...)
		run(term.ExitStatus("partial"), append(argv, "--collection-id", batch.ID)...)
	}
	run(2, "evidence", "fabric.object.resolve", "--collection-id", batch.ID, "--allow-field", "raw")
	run(2, "evidence", "fabric.collections", "--allow-field", "ip")
	// Shared risk commands must not silently accept each other's selectors.
	run(2, "evidence", "fabric.risk.list", "--collection-id", batch.ID, "--rule", "wireless.radio_busy")
	run(2, "evidence", "fabric.risk.list", "--collection-id", batch.ID, "--weak=false")
	run(2, "evidence", "wireless.risk.list", "--collection-id", batch.ID, "--rule-id", "fabric.bgp_no_prefixes")
	run(2, "evidence", "wireless.risk.list", "--collection-id", batch.ID, "--allow-field", "ip")
	run(2, "evidence", "fabric.collect.preview", "--collection-id", batch.ID, "--subject-id", "device", "--dimension", "configuration", "--select", "id=leaf-a")
	report := run(term.ExitStatus("partial"), "evidence", "fabric.risk.list", "--collection-id", batch.ID, "--severity", "high", "--limit", "1")
	var page struct {
		Operation, Status string
		Result            struct {
			Collection string `json:"collection_id"`
			Coverage   string `json:"coverage"`
		}
	}
	if err := json.Unmarshal(report, &page); err != nil || page.Operation != "fabric.risk.list" || page.Status != "partial" || page.Result.Collection != batch.ID || page.Result.Coverage != "missing" || !bytes.Contains(report, []byte("projection_unavailable")) {
		t.Fatalf("risk command: %s (%v)", report, err)
	}
	run(2, "evidence", "fabric.risk.list", "--collection-id", batch.ID, "--vni", "16777215")
	rules := run(0, "evidence", "baseline.rules", "--limit", "1")
	if !bytes.Contains(rules, []byte(`"revision"`)) || !bytes.Contains(rules, []byte(`"operation":"baseline.rules"`)) {
		t.Fatal("atomic envelope", string(rules))
	}
	filtered := run(0, "evidence", "baseline.rules", "--topic", "clock", "--platform", "h3c")
	var catalog struct {
		Result struct {
			Rows []struct {
				Topic, Platform string
				Audit           bool
			}
		}
	}
	if err := json.Unmarshal(filtered, &catalog); err != nil || len(catalog.Result.Rows) == 0 {
		t.Fatalf("filtered baseline rules: %v %s", err, filtered)
	}
	for _, row := range catalog.Result.Rows {
		if row.Topic != "clock" || row.Platform != "h3c" || !row.Audit {
			t.Errorf("unexpected filtered rule %+v", row)
		}
	}
	run(2, "evidence", "baseline.refresh.one", "--all")
	run(2, "evidence", "baseline.refresh.one", "--all=false")
	// Explicit false, zero and privileged fields stay visible to validation.
	// Each provider must reject selectors from the other two domains.
	run(2, "evidence", "baseline.rules", "--allow-field", "ip")
	run(2, "evidence", "baseline.rules", "--weak=false")
	run(2, "evidence", "baseline.rules", "--radio-id", "0")
	run(2, "evidence", "baseline.rules", "--rule-id", "fabric.bgp_no_prefixes")
	run(2, "evidence", "wireless.risk.list", "--collection-id", batch.ID, "--objects=false")
	run(2, "evidence", "fabric.diagnose", "--collection-id", batch.ID, "--scenario", "overlay", "--objects=false")
	run(2, "evidence", "baseline.rules", "--objects")
	run(2, "evidence", "baseline.assess", "--topic", "ntp")
	run(2, "evidence", "baseline.assess", "--device-key", strings.Repeat("a", 64))
	run(2, "evidence", "baseline.findings", "--report", "../outside")
	run(1, "evidence", "fabric.reproject", "--collection-id", "first", "--device-key", member.Receipt.DeviceKey())
	run(1, "evidence", "fabric.model", "--collection-id", "first", "--device-key", member.Receipt.DeviceKey())
	for _, args := range [][]string{{"fabric.refresh"}, {"fabric.collect"}, {"fabric.change.apply"}, {"fabric.members", "--collection-id", "first", "--select", "site=lab"}, {"baseline.model", "--device-key", "d"}} {
		run(2, append([]string{"evidence"}, args...)...)
	}
}

func TestEvidenceServiceAccountAndValidation(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("GATEWORK_CONFIG_HOME", t.TempDir())
	t.Setenv("GATEWORK_DATA_HOME", t.TempDir())
	run := func(code int, args ...string) string {
		t.Helper()
		var out, diag bytes.Buffer
		r := native.Runtime{Extend: suite.Register, Out: &out, Err: &diag}
		if got := r.Run(t.Context(), append(args, "--environment", "lab", "--json")); got != code {
			t.Errorf("%s exit %d want %d", args[0], got, code)
		}
		if !json.Valid(out.Bytes()) || strings.Contains(out.String()+diag.String(), "private-value") {
			t.Error("missing or unsafe diagnostic")
		}
		return out.String()
	}
	if doc := run(1, "evidence", "fabric.collections"); !strings.Contains(doc, "collection_unavailable") {
		t.Error("lost missing batch reason")
	}
	doc := run(2, "evidence", "fabric.model", "--device-key", "key", "--collection-id", "b", "--table", "private-value")
	for _, v := range []string{"invalid_value", "table", term.OperationSchema, `"operation":"fabric.model"`} {
		if !strings.Contains(doc, v) {
			t.Errorf("missing public diagnostic %s", v)
		}
	}
	run(1, "evidence", "wireless.model", "--collection-id", "b", "--device-key", "key", "--table", "radios", "--ap-key", strings.Repeat("a", 64), "--radio-id", "1", "--min-usage-percent", "0")
	run(1, "evidence", "wireless.model", "--collection-id", "b", "--device-key", "key", "--mac", "0200-5e10-0001", "--ip", "192.0.2.10", "--rssi-below", "20")
	run(1, "evidence", "wireless.model", "--collection-id", "b", "--device-key", "key", "--table", "aps", "--ap-state", "Idle")
	run(2, "evidence", "wireless.model", "--collection-id", "b", "--device-key", "key", "--table", "controller", "--radio-id", "1")
	run(2, "evidence", "wireless.risk.list", "--collection-id", "b", "--inventory-only=false")
	run(2, "evidence", "wireless.ap.list", "--collection-id", "b", "--mgmt-ip", "192.0.2.1")
	run(1, "evidence", "wireless.config.aps", "--collection-id", "b", "--device-key", "key")
	run(1, "evidence", "wireless.config.services", "--collection-id", "b", "--device-key", "key")
	run(1, "evidence", "wireless.ap.check", "--collection-id", "b", "--device-key", "key")
	run(2, "evidence", "wireless.ap.check", "--collection-id", "b")
	run(1, "evidence", "wireless.radio.check", "--collection-id", "b", "--device-key", "key", "--ap-key", strings.Repeat("a", 64), "--radio-id", "1")
	run(1, "evidence", "wireless.service.check", "--collection-id", "b", "--device-key", "key", "--target", "0200-5e20-0011")
	run(2, "evidence", "wireless.service.check", "--collection-id", "b", "--device-key", "key", "--target", "192.0.2.33")
	run(2, "evidence", "wireless.radio.check", "--collection-id", "b", "--device-key", "key", "--radio-id", "1")
	run(2, "evidence", "wireless.model", "--collection-id", "b", "--device-key", "key", "--mac", "private-value")
	run(2, "evidence", "wireless.refresh", "--dimension", "private-value", "--select", "id=ac1")
	run(2, "evidence", "wireless.collections", "--settings", "private-value")
	run(2, "evidence", "wireless.refresh", "--select", "site=lab", "--env-file", "private-value")
	run(2, "diagnose", "192.0.2.10", "--no-settings")
	run(2, "diagnose", "192.0.2.10", "--collect")
	run(2, "diagnose", "192.0.2.10", "--collect", "--exclude", "site=qa")
	run(2, "diagnose", "192.0.2.10", "--all")
	run(2, "diagnose", "192.0.2.10", "--collect", "--all", "--select", "site=qa")
	run(2, "diagnose", "192.0.2.10", "--collect", "--all", "--collection", "wireless=1")
	run(2, "evidence", "wireless.collections", "--all")
}

func TestEvidenceUsesSuiteEnvironment(t *testing.T) {
	conf := t.TempDir()
	t.Setenv("GATEWORK_CONFIG_HOME", conf)
	t.Setenv("GATEWORK_DATA_HOME", t.TempDir())
	t.Setenv("GATEWORK_ENVIRONMENT", "")
	t.Setenv("FABRIC_CONFIG", filepath.Join(conf, "fabric.yml"))
	for name, value := range map[string]string{"netops": "lab", "fabric": "other"} {
		if err := os.WriteFile(filepath.Join(conf, name+".yml"), []byte("environment: "+value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var out, diag bytes.Buffer
	r := native.Runtime{Extend: suite.Register, Out: &out, Err: &diag}
	code := r.Run(t.Context(), []string{"evidence", "fabric.collections", "--json"})
	var doc struct{ Result struct{ Environment string } }
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code != 1 || doc.Result.Environment != "lab" {
		t.Fatal(code, err, out.String(), diag.String())
	}
}

func TestWirelessEvidenceRoutes(t *testing.T) {
	t.Setenv("GATEWORK_CONFIG_HOME", t.TempDir())
	t.Setenv("GATEWORK_DATA_HOME", t.TempDir())
	registry, err := operator.NewRegistry(suite.Operations())
	if err != nil {
		t.Fatal(err)
	}
	if op, ok := registry.Lookup("wireless.current"); !ok || !slices.Equal(op.Route, []string{"netops", "evidence", op.ID}) {
		t.Fatal("missing current evidence route")
	}
	actions := []string{
		"coverage", "redundancy", "collection.resolve", "controller.list", "controller.get",
		"ap.list", "ap.get", "ap.peers", "ap.check", "radio.list", "bss.list",
		"config.aps", "config.services", "radio.check", "service.check",
		"client.list", "client.associations", "auth.sessions", "client.diagnose",
		"assessment.list", "risk.summary", "risk.list", "risk.compare",
	}
	for _, action := range actions {
		id := "wireless." + action
		op, ok := registry.Lookup(id)
		if !ok || op.Effect != "read" || !slices.Equal(op.Route, []string{"netops", "evidence", id}) {
			t.Fatalf("%s missing evidence route", id)
		}
		t.Run(action, func(t *testing.T) {
			in := map[string]any{"environment": "lab", "limit": 1, "offset": 2, "device_key": "ac"}
			switch action {
			case "collection.resolve":
				in["operation"], in["rule"] = "risk.summary", "wireless.ap_not_running"
			case "controller.list":
				in["mgmt_ip"] = "192.0.2.1"
			case "coverage", "assessment.list":
				// Both can be scoped without selecting a batch.
			case "redundancy":
				delete(in, "device_key")
				in["collection_id"] = "sample"
			case "risk.compare":
				in["before"], in["after"] = "earlier", "later"
			default:
				in["collection_id"] = "sample"
			}
			switch action {
			case "ap.list":
				in["ap_id"], in["ap_ip"], in["inventory_only"] = 3, "198.51.100.21", true
			case "ap.get", "ap.check", "radio.check", "ap.peers":
				in["ap_key"] = "ap"
			case "service.check":
				in["target"] = "02:00:5e:20:00:11"
			case "client.list":
				in["radio_id"], in["weak"], in["ap_key"] = 1, false, "ap"
			case "client.associations", "client.diagnose":
				in["target"] = "192.0.2.1"
			case "risk.list", "risk.summary":
				in["confirmation"] = "needs_verification"
				in["rule"], in["severity"] = "wireless.radio_busy", "medium"
			}
			argv, err := op.CommandLine(in)
			if err != nil || len(argv) < 4 || argv[0] != "netops" || argv[1] != "evidence" || !slices.Contains(argv, id) {
				t.Fatal(argv, err)
			}
			for key, v := range in {
				if !slices.Contains(argv, fmt.Sprintf("--%s=%v", key, v)) {
					t.Fatalf("missing %s in %v", key, argv)
				}
			}
			var out, diag bytes.Buffer
			cli := native.Runtime{Extend: suite.Register, Out: &out, Err: &diag}
			code := cli.Run(t.Context(), argv[1:])
			var doc struct{ Operation, Status string }
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code > 1 || doc.Operation != id || doc.Status != "partial" {
				t.Fatalf("%v returned %d: %s %s", argv, code, &out, &diag)
			}
		})
	}
}

func TestWirelessEvidenceRejectsMixedArguments(t *testing.T) {
	t.Setenv("GATEWORK_CONFIG_HOME", t.TempDir())
	t.Setenv("GATEWORK_DATA_HOME", t.TempDir())
	for _, args := range [][]string{
		{"wireless.coverage", "--collection-id", "sample"},
		{"wireless.redundancy", "--device-key", "ac"},
		{"wireless.controller.list", "--limit", "101"},
		{"wireless.collection.resolve", "--operation", "refresh"},
		{"wireless.collection.resolve", "--operation", "ap.list", "--collection-id", "sample"},
		{"wireless.ap.peers", "--collection-id", "sample", "--device-key", "ac"},
		{"wireless.ap.list", "--collection-id", "sample", "--ap-id", "0"},
		{"wireless.risk.summary", "--collection-id", "sample", "--confirmation", "resolved"},
		{"wireless.ap.get", "--collection-id", "sample"},
		{"wireless.client.diagnose", "--target", "192.0.2.1"},
		{"wireless.client.list", "--collection-id", "sample", "--radio-id", "0"},
		{"wireless.risk.compare", "--before", "sample"},
		{"wireless.risk.compare", "--before", "sample", "--after", "sample"},
		{"wireless.risk.list", "--collection-id", "sample", "--rule", "wireless.unknown"},
		{"wireless.risk.list", "--collection-id", "sample", "--select", "id=ac1"},
		{"wireless.change.apply", "--collection-id", "sample"},
	} {
		var out, diag bytes.Buffer
		cli := native.Runtime{Extend: suite.Register, Out: &out, Err: &diag}
		argv := append([]string{"evidence", "--json", "--environment", "lab"}, args...)
		if code := cli.Run(t.Context(), argv); code != 2 || !json.Valid(out.Bytes()) {
			t.Errorf("expected usage error for %v, got %d: %s %s", args, code, &out, &diag)
		}
	}
}

func TestWirelessReplayArgumentsRoundTrip(t *testing.T) {
	t.Setenv("GATEWORK_CONFIG_HOME", t.TempDir())
	t.Setenv("GATEWORK_DATA_HOME", t.TempDir())
	registry, err := operator.NewRegistry(suite.Operations())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		action string
		fields map[string]any
	}{
		{"collection.resolve", map[string]any{"operation": "ap.list", "device_key": "ac"}},
		{"ap.list", map[string]any{"collection_id": "one", "device_key": "ac", "ap_ip": "192.0.2.2", "ap_id": 1, "inventory_only": false}},
		{"collections", map[string]any{"limit": 1}},
		{"members", map[string]any{"collection_id": "one", "offset": 1}},
		{"current", map[string]any{"device_key": "ac", "dimension": []string{"clients", "access_points"}}},
		{"reproject", map[string]any{"collection_id": "one", "device_key": "ac", "table": "aps"}},
		{"model", map[string]any{"table": "radios", "radio_id": 1, "ap_key": strings.Repeat("a", 64), "min_usage_percent": 0}},
		{"model", map[string]any{"table": "clients", "mac": "0200-5e10-0001", "ip": "192.0.2.10", "rssi_below": 20}},
		{"model", map[string]any{"table": "aps", "ap_state": "Idle"}},
	} {
		t.Run(tc.action, func(t *testing.T) {
			op, ok := registry.Lookup("wireless." + tc.action)
			if !ok {
				t.Fatal("missing operation")
			}
			args := tc.fields
			args["environment"] = "lab"
			if tc.action == "model" {
				args["device_key"], args["collection_id"] = "ac", "one"
				args["limit"], args["offset"] = 1, 1
			}
			argv, err := op.CommandLine(args)
			if err != nil || len(argv) < 4 || !slices.Equal(argv[:2], []string{"netops", "evidence"}) || !slices.Contains(argv, op.ID) || !slices.Contains(argv, "--json") {
				t.Fatalf("route %v: %v", argv, err)
			}
			for key, v := range args {
				values, ok := v.([]string)
				if !ok {
					values = []string{fmt.Sprint(v)}
				}
				for _, value := range values {
					if !slices.Contains(argv, "--"+key+"="+value) {
						t.Fatalf("missing %s=%s in %v", key, value, argv)
					}
				}
			}
			var out, diag bytes.Buffer
			cli := native.Runtime{Extend: suite.Register, Out: &out, Err: &diag}
			code := cli.Run(t.Context(), argv[1:])
			var doc struct{ Operation, Status string }
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code != 1 || doc.Operation != op.ID || doc.Status != "partial" {
				t.Fatalf("unavailable collection returned %d: %s %s", code, &out, &diag)
			}
		})
	}
}

func TestBaselineRuleTextContinuation(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GATEWORK_HOME", "")
	t.Setenv("GATEWORK_DATA_HOME", t.TempDir())
	t.Setenv("GATEWORK_CONFIG_HOME", t.TempDir())
	t.Setenv("GATEWORK_ENVIRONMENT", "other")
	run := func(args ...string) string {
		t.Helper()
		var out, diag bytes.Buffer
		cli := native.Runtime{Extend: suite.Register, Out: &out, Err: &diag}
		if code := cli.Run(t.Context(), args); code != 0 {
			t.Fatalf("%v exited %d: %s %s", args, code, &out, &diag)
		}
		return out.String()
	}
	first := run("evidence", "baseline.rules", "--environment", "lab", "--limit", "1")
	_, tail, ok := strings.Cut(first, "下一页 netops ")
	if !ok || !strings.Contains(first, "检查项") || !strings.Contains(tail, "--revision=") || !strings.Contains(tail, "--environment=lab") || strings.Contains(tail, "--json") {
		t.Fatalf("first page: %s", first)
	}
	next, _, _ := strings.Cut(tail, "\n")
	if got := run(strings.Fields(next)...); !strings.Contains(got, "第 2–2 条") {
		t.Fatalf("next page: %s", got)
	}
}
