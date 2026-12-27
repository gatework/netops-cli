package suite_test

import (
	"bytes"
	"encoding/json"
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
