package suite_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	native "github.com/gatework/netops-cli/internal/netops"
	"github.com/gatework/netops-cli/suite"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
	wireless "github.com/gatework/wireless/operator"
)

// indexMember binds a metadata-only fixture to its inventory identity without
// claiming raw command coverage.
func indexMember(d device.Device) store.Member {
	return store.Member{Device: d, Receipt: cache.Receipt{Device: d, Source: cache.SourceStored}}
}

func TestVisibleOperationsAndMixedCoverage(t *testing.T) {
	home := t.TempDir()
	t.Setenv("GATEWORK_DATA_HOME", home)
	root := bootstrap.VersionedDir(home)
	t.Setenv("GATEWORK_CONFIG_HOME", t.TempDir())
	t.Setenv("GATEWORK_ENVIRONMENT", "wrong")
	visible := suite.ForEnvironment("lab", t.TempDir())
	reg, err := operator.NewRegistry(visible)
	if err != nil {
		t.Fatal(err)
	}
	read, err := operator.ParseGrants("")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	a := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1"), Site: "hq"}
	b := device.Device{ID: "missing", Mgmt: netip.MustParseAddr("192.0.2.2"), Site: "hq"}
	outside := device.Device{ID: "lab", Mgmt: netip.MustParseAddr("192.0.2.3"), Site: "hq", Role: "lab"}
	c := store.Collection{Module: "baseline", ID: "base", Started: now, Finished: now, Devices: []store.Member{indexMember(a), indexMember(b), indexMember(outside)}, Findings: []store.Finding{{DeviceKey: cache.DeviceKey(a, ""), Status: "fail", Rule: "ntp", Severity: "high"}}}
	if err := store.Publish(t.Context(), root, "lab", c); err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"select": []string{"site=hq"}, "exclude": []string{"role=lab"}, "limit": 1, "offset": 1}
	doc, err := reg.Call(t.Context(), "netops.check", args, read)
	if err != nil || doc["status"] != "partial" {
		t.Fatalf("mixed scope and pagination: %#v %v", doc, err)
	}
	var stdout bytes.Buffer
	cli := native.Runtime{Extend: suite.Register, Out: &stdout, Err: io.Discard}
	if code := cli.Run(t.Context(), []string{"check", "--select", "site=hq", "--exclude", "role=lab", "--environment", "lab", "--offset", "1", "--limit", "1", "--json"}); code != 1 {
		t.Fatalf("native mixed exit %d, output %s", code, &stdout)
	}
	var output struct {
		Status string
		Issues []map[string]any
	}
	if err := json.Unmarshal(stdout.Bytes(), &output); err != nil || output.Status != "partial" || len(output.Issues) == 0 {
		t.Fatalf("native mixed output: %v %s", err, &stdout)
	}
	next := doc["next_actions"].([]map[string]any)
	if len(next) != 1 || next[0]["operation"] != "baseline.check.collect" {
		t.Fatalf("wrong follow-up %v", next)
	}
	scope := next[0]["arguments"].(map[string]any)
	if scope["environment"] != "lab" || !slices.Equal(scope["select"].([]string), []string{"id=missing,ip=192.0.2.2"}) || scope["exclude"].([]string)[0] != "role=lab" {
		t.Fatalf("scope changed: %v", scope)
	}
	argv, ok := next[0]["cli"].([]string)
	if !ok || len(argv) < 2 || argv[0] != "baseline" || !slices.Contains(argv, "--collect") {
		t.Fatalf("follow-up has no native collection command: %v", argv)
	}
	for _, value := range []string{"lab", "id=missing,ip=192.0.2.2", "role=lab"} {
		if !slices.ContainsFunc(argv, func(arg string) bool { return arg == value || strings.HasSuffix(arg, "="+value) }) {
			t.Fatalf("native follow-up dropped %s: %v", value, argv)
		}
	}
	if _, err := reg.Call(t.Context(), "netops.check", map[string]any{"environment": "wrong"}, read); !errors.Is(err, operator.ErrArguments) {
		t.Fatalf("endpoint override: %v", err)
	}
	args["collection"] = c.ID
	pinned, err := reg.Call(t.Context(), "netops.check", args, read)
	if err != nil || pinned["status"] != "partial" || len(pinned["next_actions"].([]map[string]any)) != 0 {
		t.Fatalf("historical gap offered a live refresh: %#v %v", pinned, err)
	}
	session, closeSession := suite.Session()
	defer closeSession()
	stdio, err := operator.NewRegistry(session)
	if err != nil {
		t.Fatal(err)
	}
	item, err := stdio.Call(t.Context(), "netops.describe", map[string]any{"operation": "netops.watch.status"}, read)
	if err != nil || item["result"].(operator.Operation).ID != "netops.watch.status" {
		t.Fatalf("describe session helper: %v", err)
	}
	catalog, err := reg.Call(t.Context(), "netops.describe", map[string]any{"full": true}, read)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range catalog["result"].([]operator.Operation) {
		if !strings.HasPrefix(v.ID, "netops.") || v.ID == "netops.watch.status" {
			t.Fatalf("foreign HTTP operation %s", v.ID)
		}
	}
}

func TestHistoricalPathStaysInPinnedDomain(t *testing.T) {
	home := t.TempDir()
	t.Setenv("GATEWORK_DATA_HOME", home)
	root := bootstrap.VersionedDir(home)
	t.Setenv("GATEWORK_CONFIG_HOME", t.TempDir())
	ac := device.Device{ID: "ac", Name: "ac", Mgmt: netip.MustParseAddr("192.0.2.4"), Platform: "h3c_wireless"}
	start := time.Now().UTC()
	oldObservation := start.Add(-48 * time.Hour)
	for i, id := range []string{"past", "now"} {
		when := start.Add(time.Duration(i) * time.Minute)
		ac.Site = id
		c := store.Collection{Module: "wireless", ID: id, Started: when, Finished: when, Devices: []store.Member{indexMember(ac)}, Locations: []store.Location{{DeviceKey: cache.DeviceKey(ac, ""), Kind: "wireless_association", Subject: "192.0.2.7", Location: "ap-" + id, ObservedAt: oldObservation}}}
		if err := store.Publish(t.Context(), root, "lab", c); err != nil {
			t.Fatal(err)
		}
	}
	reg, err := operator.NewRegistry(suite.ForEnvironment("lab", t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	read, _ := operator.ParseGrants("")
	args := map[string]any{"source": "192.0.2.7", "destination": "192.0.2.10", "collection": []string{"wireless=past"}, "select": []string{"id=ac"}}
	doc, err := reg.Call(t.Context(), "netops.path", args, read)
	if err != nil || doc["status"] != "partial" {
		t.Fatalf("wireless-only path: %v %v", doc, err)
	}
	b, err := json.Marshal(doc["result"])
	if err != nil {
		t.Fatal(err)
	}
	// The managed projection exposes the AP key scoped to the controller.
	// Check both the historical identity and the absence of plaintext aliases.
	pinned := func(body []byte) bool {
		key := cache.DeviceKey(ac, "")
		return bytes.Contains(body, []byte(wireless.APKey(key, "ap-past"))) &&
			!bytes.Contains(body, []byte(wireless.APKey(key, "ap-now"))) &&
			!bytes.Contains(body, []byte("ap-past")) && !bytes.Contains(body, []byte("ap-now"))
	}
	if !pinned(b) {
		t.Fatalf("historical evidence changed: %s", b)
	}
	delete(args, "collection")
	args["select"] = []string{"site=past"}
	doc, err = reg.Call(t.Context(), "netops.path", args, read)
	if err != nil {
		t.Fatal(err)
	}
	b, err = json.Marshal(doc["result"])
	if err != nil || !pinned(b) {
		t.Fatalf("newest matching scope: %v %s", err, b)
	}
	issues, _ := doc["issues"].([]map[string]any)
	if !slices.ContainsFunc(issues, func(issue map[string]any) bool { return issue["code"] == "stale_wireless" }) {
		t.Fatalf("fresh publication hid archived sample time: %v", issues)
	}
	args["collection"] = []string{"swtele=past", "wireless=past"}
	doc, err = reg.Call(t.Context(), "netops.path", args, read)
	if err != nil || doc["status"] != "partial" || !slices.Contains(doc["evidence"].([]string), "past") {
		t.Fatalf("lost valid evidence next to foreign collection: %v %v", doc, err)
	}
	args["collection"] = []string{"swtele=past"}
	doc, err = reg.Call(t.Context(), "netops.path", args, read)
	if err != nil || doc["status"] != "partial" {
		t.Fatalf("foreign collection: %v %v", doc, err)
	}
}

func TestNativeApplyHandoffKeepsImplicitEnvironment(t *testing.T) {
	for _, module := range []string{"fabric", "firemon"} {
		t.Run(module, func(t *testing.T) {
			checkHandoff(t, module)
		})
	}
}

func checkHandoff(t *testing.T, module string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("GATEWORK_CONFIG_HOME", t.TempDir())
	t.Setenv("GATEWORK_DATA_HOME", home)
	root := bootstrap.VersionedDir(home)
	t.Setenv("GATEWORK_ENVIRONMENT", "lab")
	ref := strings.Repeat("a", 64)
	if err := store.IndexChange(t.Context(), root, "lab", module, ref, "", ""); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	cli := native.Runtime{Extend: suite.Register, Out: &out, Err: io.Discard}
	if code := cli.Run(t.Context(), []string{"change", "--apply", ref, "--confirm", ref, "--json"}); code != 4 {
		t.Fatalf("exit %d: %s", code, &out)
	}
	var doc struct {
		Result struct {
			CLI   []string
			Usage string
		}
		Status string
	}
	want := []string{module, "change", "--show", ref, "--environment", "lab"}
	if module == "firemon" {
		want = []string{module, "change", "--apply", ref, "--confirm", "CONFIRM_DIGEST", "--environment", "lab"}
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Status != "requires_operator" || !slices.Equal(doc.Result.CLI, want) {
		t.Fatalf("incomplete handoff: %v %s", err, &out)
	}
	if module == "fabric" && (!strings.Contains(doc.Result.Usage, "--show "+ref) || strings.Contains(doc.Result.Usage, "--apply") || strings.Contains(doc.Result.Usage, "--confirm")) {
		t.Fatalf("Fabric handoff must start with review: %v", doc.Result.Usage)
	}
	if module == "firemon" && (!strings.Contains(doc.Result.Usage, "--confirm-scope") || !strings.Contains(doc.Result.Usage, "--environment lab")) {
		t.Fatalf("incomplete approval instructions: %v", doc.Result.Usage)
	}
}
