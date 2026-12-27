package netops

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/snapshot"
)

func TestRetiredCommandsAndFlagsNeverOpenDevice(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{s: &fakeSession{}}
	r, _, stderr := testRuntime(t, d)
	r.Environ["NETOPS_CONFIG"] = filepath.Join(r.Home, "missing")
	for _, tc := range []struct {
		args []string
		hint string
	}{
		{[]string{"collect", "--host", "192.0.2.1"}, "--host"},
		{[]string{"collect", "--workers", "5"}, "--workers"},
		{[]string{"topology", "discover", "--online"}, "--online"},
		{[]string{"topology", "discover", "--collect", "--offline"}, "offline"},
		{[]string{"topology", "discover", "--live", "--max-age", "10m"}, "max-age"},
		{[]string{"topology", "discover", "--max-age", "10m"}, "max-age"},
		{[]string{"topology", "discover", "--live", "--snapshot", "existing"}, "snapshot"},
		{[]string{"backup", "run", "--json"}, "invalid_arguments"},
		{[]string{"exec", "run"}, "run"},
		{[]string{"deploy", "apply"}, "deploy"},
		{[]string{"topology", "apply"}, "apply"},
		{[]string{"cache", "unknown", "--help"}, "unknown"},
		{[]string{"settings", "unknown", "--help"}, "unknown"},
		{[]string{"topology", "typo", "--help"}, "typo"},
		{[]string{"change", "plan", "deploy"}, "plan"},
		{[]string{"change", "--plan", "--kind", "typo"}, "--kind"},
	} {
		stderr.Reset()
		if code := r.Run(t.Context(), tc.args); code != 2 || !strings.Contains(stderr.String(), tc.hint) || d.opened != 0 {
			t.Fatalf("%v: exit %d, opened %d, stderr %q", tc.args, code, d.opened, stderr)
		}
	}
}

func TestDiscoveryCollectionMaxAgeReusesObservedNeighbors(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{s: &fakeSession{reply: func(string) string {
		return "Device ID: peer\nInterface: Gi1/0/1, Port ID (outgoing port): Gi1/0/2\n"
	}}}
	r, out, diag := testRuntime(t, d)
	configureTestEnvironment(t, &r, testDevice("1"))
	for i, flags := range [][]string{{"--collect", "--max-age", "10m"}, {"--collect", "--max-age", "10m"}, {"--live"}} {
		args := append([]string{"topology", "discover", "--select", "id=1", "--json", "--quiet"}, flags...)
		out.Reset()
		diag.Reset()
		if status := r.Run(t.Context(), args); status != 0 || d.opened != []int{1, 1, 2}[i] || !strings.Contains(out.String(), "peer") {
			t.Fatalf("%v: exit %d, dials %d, stderr %s, result %s", args, status, d.opened, diag, out)
		}
	}
}

func TestStoredTopologyRespectsScopeAndNeverOpensDevice(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{s: &fakeSession{}}
	r, out, stderr := testRuntime(t, d)
	first, second := testDevice("1"), testDevice("2")
	r.Source = inventory.Static{Records: []device.Device{first, second}}
	root := t.TempDir()
	at := time.Date(2026, 11, 11, 1, 2, 3, 0, time.UTC)
	c := capture.Capture{Host: first.Mgmt, Outputs: []capture.Output{
		{Command: "show cdp neighbors detail", Raw: "Device ID: peer\nInterface: Gi1/0/1, Port ID (outgoing port): Gi1/0/2\n", RecordedAt: at},
		{Command: "show running-config", Raw: "interface GigabitEthernet1/0/1\n description to-peer\n!\n", RecordedAt: at},
	}}
	if err := snapshot.WriteExport(t.Context(), filepath.Join(root, first.Mgmt.String()), "operator-network", first, c); err != nil {
		t.Fatal(err)
	}
	id := importTestSnapshot(t, &r, out, root, first, second)
	for _, tc := range []struct {
		action, selected string
		code             int
	}{
		{"discover", "sw1", 0}, {"discover", "sw2", 1},
	} {
		out.Reset()
		stderr.Reset()
		args := []string{"topology", tc.action, "--snapshot", id, "--select", tc.selected, "--json", "--quiet"}
		if code := r.Run(t.Context(), args); code != tc.code || d.opened != 0 || stderr.Len() != 0 {
			t.Fatalf("%v: exit %d, opened %d, stderr %q", args, code, d.opened, stderr)
		}
		var doc struct {
			Schema, Operation string
			Result            runResult
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Schema != "gatework.operation.v2" || doc.Operation != "netops.topology."+tc.action || len(doc.Result.Receipts) != 1 {
			t.Fatalf("%v: %s, %v", args, out, err)
		}
		rec := doc.Result.Receipts[0]
		if len(doc.Result.Targets) != 1 || rec.Device.Name != tc.selected || rec.Stored != (tc.code == 0) {
			t.Fatalf("unexpected evidence: %+v", rec)
		}
		if tc.code == 0 && (len(doc.Result.Topology) != 1 || !rec.Dimensions[0].ObservedAt.Equal(at)) {
			t.Fatalf("missing stored observation: %+v", rec)
		}
	}
}

func TestCollectionStatusDistinguishesFailuresAndEmptySelection(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{s: &fakeSession{text: "hostname sw1\n"}}
	r, out, stderr := testRuntime(t, d)
	if code := r.Run(t.Context(), []string{"collect", "--quiet"}); code != 0 {
		t.Fatal(code, stderr)
	}
	if code := r.Run(t.Context(), []string{"cache", "status", "--select", "sw2", "--quiet"}); code != 1 {
		t.Fatalf("no evidence: exit %d, output %s", code, out)
	}
	store, err := snapshot.OpenDevice(filepath.Join(r.latest(), "runtime"), testDevice("1"))
	if err != nil {
		t.Fatal(err)
	}
	dev := testDevice("1")
	if err := store.SetStatus(t.Context(), dev.Mgmt, cache.Status{LastAttempt: time.Now(), Failure: failure.CodeTimeout}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := r.Run(t.Context(), []string{"cache", "status", "--quiet"}); code != 1 || !strings.Contains(out.String(), "超时") {
		t.Fatalf("runtime failure: exit %d, output %s", code, out)
	}
	if d.opened != 1 || stderr.Len() != 0 {
		t.Fatalf("opened %d, stderr %q", d.opened, stderr)
	}
}

func TestCancelledQuietQueryReturnsInterrupted(t *testing.T) {
	t.Parallel()
	r, out, stderr := testRuntime(t, &fakeDialer{s: &fakeSession{}})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if code := r.Run(ctx, []string{"inventory", "list", "--quiet"}); code != 130 || out.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("cancelled exit %d, stdout %s stderr %s", code, out, stderr)
	}
}

type interruptedCollection struct{ cancel context.CancelFunc }

func (d interruptedCollection) CheckCredentials(context.Context, device.Device) error { return nil }
func (d interruptedCollection) Open(ctx context.Context, _ device.Device, _ func(context.Context, ops.Session) error) (error, error) {
	d.cancel()
	return ctx.Err(), nil
}

func TestInterruptedCollectionRetainsScopedReceipts(t *testing.T) {
	t.Parallel()
	for _, jsonOutput := range []bool{false, true} {
		r, out, stderr := testRuntime(t, &fakeDialer{})
		ctx, cancel := context.WithCancel(t.Context())
		r.Dialer = interruptedCollection{cancel}
		r.Source = inventory.Static{Records: []device.Device{testDevice("1"), testDevice("2")}}
		args := []string{"collect", "--command", "show version", "--parallel", "1"}
		if jsonOutput {
			args = append(args, "--json", "--quiet")
		}
		code := r.Run(ctx, args)
		cancel()
		if code != 130 {
			t.Fatalf("%v: exit %d, stderr %s", args, code, stderr)
		}
		if !jsonOutput {
			if out.Len() != 0 || !strings.Contains(stderr.String(), "已取消") || strings.Contains(stderr.String(), "sw2(") {
				t.Fatalf("stdout %s, stderr %s", out, stderr)
			}
			continue
		}
		var doc struct {
			Schema, Operation string
			Result            runResult
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil || stderr.Len() != 0 || doc.Schema != "gatework.operation.v2" || doc.Operation != "netops.collect" || doc.Result.Success || len(doc.Result.Receipts) != 2 {
			t.Fatalf("lost cancellation account: stdout %s, stderr %s, err %v", out, stderr, err)
		}
		for _, rec := range doc.Result.Receipts {
			if rec.Failure != failure.CodeCancelled || rec.Stored {
				t.Fatalf("unexpected cancelled receipt: %+v", rec)
			}
		}
	}
}

func TestStandaloneSnapshotCanSupplyDeviceIdentity(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{s: &fakeSession{}}
	r, out, stderr := testRuntime(t, d)
	r.Source = nil
	dev := testDevice("1")
	root := t.TempDir()
	c := capture.Capture{Host: dev.Mgmt, Outputs: []capture.Output{{Command: "show cdp neighbors detail", Raw: "Device ID: peer\nInterface: Gi1/0/1, Port ID (outgoing port): Gi1/0/2\n", RecordedAt: time.Now()}}}
	if err := snapshot.WriteExport(t.Context(), filepath.Join(root, dev.Mgmt.String()), "operator-network", dev, c); err != nil {
		t.Fatal(err)
	}
	id := importTestSnapshot(t, &r, out, root, dev)
	args := []string{"topology", "discover", "--snapshot", id, "--platform", dev.Platform, "--select", dev.Mgmt.String(), "--json", "--quiet"}
	if code := r.Run(t.Context(), args); code != 0 || stderr.Len() != 0 || d.opened != 0 {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	var doc struct{ Result runResult }
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || len(doc.Result.Topology) != 1 || len(doc.Result.Topology[0].Neighbors) != 1 || doc.Result.Topology[0].Neighbors[0].System != "peer" {
		t.Fatalf("missing stored neighbor: %s, %v", out, err)
	}
}

type timeoutDialer struct{ opened []device.Device }

func (d *timeoutDialer) CheckCredentials(context.Context, device.Device) error { return nil }
func (d *timeoutDialer) Open(_ context.Context, dev device.Device, _ func(context.Context, ops.Session) error) (error, error) {
	d.opened = append(d.opened, dev)
	return failure.New(failure.CodeTimeout, "fixture"), nil
}

func TestFailedTopologyAcquisitionDoesNotReportStoredNeighbors(t *testing.T) {
	t.Parallel()
	d := &timeoutDialer{}
	r, out, stderr := testRuntime(t, &fakeDialer{})
	r.Dialer = d
	first := testDevice("1")
	r.Source = inventory.Static{Records: []device.Device{first, testDevice("2")}}
	c := capture.Capture{Host: first.Mgmt, Outputs: []capture.Output{{Command: "show cdp neighbors detail", Raw: "Device ID: previous-peer\nInterface: Gi1/0/1, Port ID (outgoing port): Gi1/0/2\n", RecordedAt: time.Now().Add(-24 * time.Hour)}}}
	st, err := snapshot.OpenDevice(r.topologySnapshot(), first)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Save(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	args := []string{"topology", "discover", "--live", "--select", "sw1", "--json", "--quiet"}
	if code := r.Run(t.Context(), args); code != 1 || stderr.Len() != 0 || len(d.opened) != 1 || d.opened[0].ID != first.ID {
		t.Fatalf("exit %d, opened %+v, stderr %s", code, d.opened, stderr)
	}
	var doc struct{ Result runResult }
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || len(doc.Result.Receipts) != 1 || len(doc.Result.Topology) != 0 {
		t.Fatalf("unexpected evidence: %s, %v", out, err)
	}
	rec := doc.Result.Receipts[0]
	if rec.Source != cache.SourceUnavailable || rec.Stored || rec.Failure != failure.CodeTimeout || strings.Contains(out.String(), "previous-peer") {
		t.Fatalf("stale neighbor: %+v", rec)
	}
}

func TestBackupDiffThresholdUsesReportedNormalizedChange(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{s: &fakeSession{}}
	r, out, stderr := testRuntime(t, d)
	var batches []string
	for _, config := range []string{"hostname sw1\n! before\n", "hostname sw1\n! after\n", "hostname sw2\n"} {
		d.s.text = config
		out.Reset()
		if code := r.Run(t.Context(), []string{"collect", "--json", "--quiet"}); code != 0 {
			t.Fatal(code, stderr)
		}
		var doc struct{ Result runResult }
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Result.Operation != "collect" {
			t.Fatalf("collect operation %q: %v", doc.Result.Operation, err)
		}
		batches = append(batches, doc.Result.Directory)
	}
	for _, tc := range []struct {
		to, want  int
		threshold bool
	}{{1, 0, true}, {2, 0, false}, {2, 3, true}} {
		out.Reset()
		args := []string{"backup", "diff", "192.0.2.1", "--from", batches[0], "--to", batches[tc.to], "--json", "--quiet"}
		if tc.threshold {
			args = append(args, "--fail-on", "changed")
		}
		if code := r.Run(t.Context(), args); code != tc.want || d.opened != 3 || stderr.Len() != 0 {
			t.Fatalf("%v: exit %d, opened %d, stderr %s", args, code, d.opened, stderr)
		}
		var doc struct{ Result struct{ Changed bool } }
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Result.Changed != (tc.to == 2) {
			t.Fatalf("invalid diff: %s %v", out, err)
		}
	}
}

func TestCollectionArtifactsStayWithTheirDeviceAndPurpose(t *testing.T) {
	t.Parallel()
	dialer := &fakeDialer{s: &fakeSession{text: "hostname lab\n"}}
	r, out, stderr := testRuntime(t, dialer)
	dev := testDevice("1")
	collect := func(args ...string) string {
		t.Helper()
		r.Source = inventory.Static{Records: []device.Device{dev}}
		out.Reset()
		if code := r.Run(t.Context(), append([]string{"collect", "--quiet", "--json"}, args...)); code != 0 {
			t.Fatal(code, stderr)
		}
		var doc struct{ Result runResult }
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		return doc.Result.Directory
	}
	first := collect()
	commands := []string{"--command", "show version", "--max-age", "1h"}
	runtimeBatch := collect(commands...)
	collect(commands...)
	dev.ID = "replacement"
	collect(commands...)
	dev.Labels = map[string]string{"view": "second"}
	collect(commands...)
	second := collect()
	if dialer.opened != 5 {
		t.Fatalf("opened %d sessions, want 5", dialer.opened)
	}
	for _, args := range [][]string{
		{"backup", "export", dev.Mgmt.String(), "--batch", runtimeBatch},
		{"backup", "diff", dev.Mgmt.String(), "--from", first, "--to", second},
	} {
		out.Reset()
		if code := r.Run(t.Context(), args); code != 1 || out.Len() != 0 {
			t.Fatalf("%v: exit %d, stdout %q", args, code, out)
		}
	}
}

func TestCollectionStatusVerifiesBackupBytes(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{s: &fakeSession{text: "hostname sw1\n"}}
	r, out, stderr := testRuntime(t, d)
	dev := testDevice("1")
	dev.Site = "lab"
	r.Source = inventory.Static{Records: []device.Device{dev}}
	if code := r.Run(t.Context(), []string{"collect", "--quiet"}); code != 0 {
		t.Fatal(code, stderr)
	}
	file := filepath.Join(r.latest(), "backup", "sw1-192.0.2.1.txt")
	if err := os.WriteFile(file, []byte("hostname sw2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := r.Run(t.Context(), []string{"cache", "status", "--select", "site=lab", "--quiet", "--json"}); code != 1 || d.opened != 1 {
		t.Fatalf("exit %d, opened %d, %s", code, d.opened, stderr)
	}
	var doc struct{ Result collectionObservations }
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Result.Backup == nil || doc.Result.Backup.Counts.Invalid != 1 {
		t.Fatalf("unexpected backup status: %s %v", out, err)
	}
}

type staleInventory struct{ inventory.Static }

func (s staleInventory) Devices(ctx context.Context) ([]device.Device, inventory.Report, error) {
	records, report, err := s.Static.Devices(ctx)
	report.Stale = true
	return records, report, err
}

func TestExplicitInventoryAcquisitionRejectsStaleFallback(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{}
	r, out, stderr := testRuntime(t, d)
	r.Source = staleInventory{inventory.Static{Records: []device.Device{testDevice("1")}}}
	if code := r.Run(t.Context(), []string{"inventory", "list", "--live", "--json", "--quiet"}); code != 1 || d.opened != 0 || stderr.Len() != 0 {
		t.Fatalf("exit %d, opened %d, stderr %s", code, d.opened, stderr)
	}
	var doc struct{ Result runResult }
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Result.Success || doc.Result.Reason != "inventory_refresh_failed" || len(doc.Result.Targets) != 0 {
		t.Fatalf("stale inventory marked current: %s, %v", out, err)
	}
}

func TestCollectionAndStatusUseTheSamePositiveAndNegativeScope(t *testing.T) {
	t.Parallel()
	devices := []device.Device{testDevice("1"), testDevice("2"), testDevice("3")}
	for i := range devices {
		devices[i].Vendor, devices[i].Model, devices[i].Site = "Cisco", "C9300", "hq"
	}
	devices[1].Name = "lab-switch"
	devices[2].Vendor = "Other"
	d := &fakeDialer{s: &fakeSession{text: "hostname current\n"}}
	r, out, stderr := testRuntime(t, d)
	r.Source = inventory.Static{Records: devices}
	scope := []string{"--select", "site=hq vendor=cisco model=C93*", "--select", "ip=192.0.2.3", "--exclude", "hostname=LAB-*", "--exclude", "ip=192.0.2.3-4"}
	if code := r.Run(t.Context(), append([]string{"collect", "--json", "--quiet"}, scope...)); code != 0 || d.opened != 1 {
		t.Fatalf("exit %d opened %d: %s", code, d.opened, stderr)
	}
	var collected struct{ Result runResult }
	if err := json.Unmarshal(out.Bytes(), &collected); err != nil || len(collected.Result.Backups) != 1 || collected.Result.Backups[0].Host != "192.0.2.1" {
		t.Fatalf("unexpected backups: %s %v", out, err)
	}
	out.Reset()
	if code := r.Run(t.Context(), append([]string{"cache", "status", "--json", "--quiet"}, scope...)); code != 0 || d.opened != 1 {
		t.Fatalf("status: exit %d %s", code, stderr)
	}
	var status struct{ Result collectionObservations }
	if err := json.Unmarshal(out.Bytes(), &status); err != nil || status.Result.Backup == nil || status.Result.Backup.Counts.Selected != 1 {
		t.Fatalf("unexpected status: %s %v", out, err)
	}
	out.Reset()
	if code := r.Run(t.Context(), []string{"collect", "--exclude", "ip=192.0.2.1-3", "--json", "--quiet"}); code != 1 || d.opened != 1 {
		t.Fatalf("empty selection: exit %d opened %d", code, d.opened)
	}
	if code := r.Run(t.Context(), []string{"collect", "--exclude", "ip=192.0.2.4-1"}); code != 2 || d.opened != 1 {
		t.Fatalf("invalid range: exit %d opened %d", code, d.opened)
	}
}

func TestSnapshotHostnameExclusionOverridesInventoryAlias(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{}
	r, out, diag := testRuntime(t, d)
	dev := testDevice("1")
	dev.Name, dev.Vendor, dev.Model = "management-name", "Cisco", "C9300"
	r.Source = inventory.Static{Records: []device.Device{dev}}
	root := t.TempDir()
	c := capture.Capture{Host: dev.Mgmt, Prompt: "different-host#", Outputs: []capture.Output{{Command: "show cdp neighbors detail", Raw: "Device ID: peer\nInterface: Gi1/0/1, Port ID (outgoing port): Gi1/0/2\n", RecordedAt: time.Now()}}}
	if err := snapshot.WriteExport(t.Context(), filepath.Join(root, dev.Mgmt.String()), "operator-network", dev, c); err != nil {
		t.Fatal(err)
	}
	id := importTestSnapshot(t, &r, out, root, dev)
	args := []string{"topology", "discover", "--snapshot", id, "--select", "vendor=cisco model=C9*", "--exclude", "hostname=different-host", "--quiet", "--json"}
	if code := r.Run(t.Context(), args); code != 1 || d.opened != 0 {
		t.Fatalf("exit %d %s", code, diag)
	}
	var doc struct{ Result runResult }
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || len(doc.Result.Targets) != 0 || len(doc.Result.Topology) != 0 {
		t.Fatalf("excluded previous hostname: %s %v", out, err)
	}
}

func TestFreshReadSkipsCredentialDiscovery(t *testing.T) {
	t.Parallel()
	for _, extra := range [][]string{nil, {"--command", "show version"}} {
		dialer := &fakeDialer{s: &fakeSession{text: "hostname sw1\n"}}
		r, out, diag := testRuntime(t, dialer)
		args := append([]string{"collect", "--quiet", "--json", "--max-age", "1h"}, extra...)
		if code := r.Run(t.Context(), args); code != 0 || dialer.opened != 1 {
			t.Fatalf("prime: %d %s", code, out)
		}
		r.Dialer = nil
		out.Reset()
		args = append(args, "--env-file", filepath.Join(t.TempDir(), "missing-private-file"))
		if code := r.Run(t.Context(), args); code != 0 || strings.Contains(out.String()+diag.String(), "missing-private-file") {
			t.Fatalf("replay: %d %s %s", code, out, diag)
		}
	}
}

func TestCollectedRuntimeImportScope(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"default", "operator-network"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := &fakeDialer{s: &fakeSession{text: "hostname sw1\n"}}
			r, out, stderr := testRuntime(t, d)
			dev := testDevice("1")
			if name != "default" {
				configureTestEnvironment(t, &r, dev)
			}
			if code := r.Run(t.Context(), []string{"collect", "--command", "show version", "--json", "--quiet"}); code != 0 {
				t.Fatal(code, stderr)
			}
			var doc struct{ Result runResult }
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			inv, _ := device.New([]device.Device{dev})
			result, _, err := snapshot.ImportSet(t.Context(), t.TempDir(), name, inv, doc.Result.Directory, true)
			if err != nil || result.Updated != 1 || d.opened != 1 {
				t.Fatalf("runtime preview: %+v %v opens=%d", result, err, d.opened)
			}
			if _, _, err := snapshot.ImportSet(t.Context(), t.TempDir(), "another", inv, doc.Result.Directory, true); !errors.Is(err, snapshot.ErrCorrupt) {
				t.Fatalf("wrong environment: %v", err)
			}
		})
	}
}
