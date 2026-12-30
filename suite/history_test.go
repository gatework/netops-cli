package suite

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
)

func TestHistoryCutover(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	now := time.Now().UTC()
	p := defaultRetention()
	path, err := store.Path(root, "lab")
	if err != nil {
		t.Fatal(err)
	}
	d := device.Device{ID: "leaf", Mgmt: netip.MustParseAddr("192.0.2.7")}
	for i, id := range []string{"old", "new"} {
		at := now.AddDate(0, 0, 90*(i-1))
		c := store.Collection{Module: "fabric", ID: id, Started: at, Finished: at, Devices: []store.Member{{Device: d, Receipt: cache.Receipt{Device: d, Source: cache.SourceUnavailable, Failure: failure.CodeIncomplete}}}}
		if err := store.Publish(ctx, root, "lab", c); err != nil {
			t.Fatal(err)
		}
	}
	h := store.Hold{Kind: "fabric_risk", Owner: "lab-test", CollectionID: "old"}
	run := func(action, dest string) historyResult {
		t.Helper()
		got, err := manageHistory(ctx, path, "lab", action, p, h, dest, "", now)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := run("hold", ""); got.Summary.Candidates != 0 || got.Summary.Held != 1 {
		t.Fatal(got)
	} else if _, ok := any(got.Summary.Capacity).(interface {
		HeldUsage(kind string) (int, int64)
	}); ok {
		checkHistoryLabels(t, got, "引用保护 1 批", "Fabric 未结风险 1 批、0 B")
	}
	if got := run("release", ""); got.Summary.Candidates != 1 {
		t.Fatal(got)
	}
	backup := filepath.Join(root, "before.sqlite")
	rehearsal := run("rehearse", backup)
	checkHistoryLabels(t, rehearsal, "演练副本回收前", "私有备份", "演练副本回收后")
	if rehearsal.Summary.Removed != 1 || rehearsal.Backup == nil {
		t.Fatal(rehearsal)
	}
	if got := run("verify", ""); got.Summary.Collections != 2 || got.Summary.Candidates != 1 || got.Summary.Capacity.BackupBytes != 0 {
		t.Fatal(got)
	}
	if _, err := manageHistory(ctx, path, "lab", "prune", p, h, backup, "", now); !errors.Is(err, os.ErrExist) {
		t.Fatal("backup overwrite", err)
	}
	slot := filepath.Join(filepath.Dir(path), ".retention", "lab", "before-prune.sqlite")
	if err := os.MkdirAll(filepath.Dir(slot), 0700); err != nil {
		t.Fatal(err)
	}
	if err := store.Export(ctx, path, slot, true); err != nil {
		t.Fatal(err)
	}
	prior, err := os.Stat(slot)
	if err != nil {
		t.Fatal(err)
	}
	got, err := rotateHistory(ctx, path, "lab", p, now)
	if err != nil || got.Summary.Removed != 1 || got.Backup == nil || got.Backup.File != slot || store.VerifyHistory(ctx, slot, "lab") != nil {
		t.Fatal(got, err)
	}
	current, err := os.Stat(slot)
	if err != nil {
		t.Fatal(err)
	}
	report := got.Summary.CapacityReport
	if report == nil || report.SourceAfter == nil || report.SourceBefore.BackupBytes != prior.Size() || report.Backup.BackupBytes != 0 || report.Backup.DatabaseBytes != current.Size() || report.SourceAfter.BackupBytes != current.Size() {
		t.Fatalf("managed slot was counted incorrectly %+v", report)
	}
	checkHistoryLabels(t, got, "原库回收前", "私有备份", "原库回收后")
	payload, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"capacity", "capacity_report", "source_before", "backup", "source_after", "measured_at", "generation"} {
		if !strings.Contains(string(payload), "\""+key+"\":") {
			t.Fatalf("missing %s", key)
		}
	}
	status := run("status", "")
	if status.Summary.Collections != 1 || status.Summary.Candidates != 0 || status.Summary.Capacity.BackupBytes != current.Size() || status.Summary.CapacityReport != nil {
		t.Fatal(status)
	}
	checkHistoryLabels(t, status, "当前原库")
	checkHistorySchema(t, status)
	if noop, err := rotateHistory(ctx, path, "lab", p, now); err != nil || noop.Backup != nil || noop.Summary.CapacityReport != nil {
		t.Fatal(noop, err)
	}
	report.SourceAfter, report.AfterIssue = nil, failure.CodeCancelled
	checkHistoryLabels(t, got, "回收事务已提交", "cancelled", "无需重复回收")
}

func checkHistorySchema(t *testing.T, status historyResult) {
	t.Helper()
	op := historyOperation()
	op.Invoke = func(context.Context, input) (input, error) {
		doc := newOutcome("history.status").document()
		doc["result"] = status.statusV1()
		return doc, nil
	}
	registry, err := operator.NewRegistry([]operator.Operation{op})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := registry.Call(t.Context(), op.ID, input{"environment": status.Environment}, nil)
	if err != nil {
		t.Fatalf("current status: %v", err)
	}
	// A strict v1 consumer must see exactly the old read-only result.
	current, err := json.Marshal(doc["result"])
	if err != nil {
		t.Fatal(err)
	}
	legacy := *status.Summary.Capacity
	legacy.MeasuredAt, legacy.Generation = "", ""
	status.Summary.Capacity = &legacy
	expected, err := json.Marshal(status)
	if err != nil || !bytes.Equal(current, expected) {
		t.Fatalf("unexpected status fields: %s, want %s (%v)", current, expected, err)
	}
	doc["result"] = status
	if err := registry.ValidateResult(op.ID, doc); err != nil {
		t.Fatalf("legacy status: %v", err)
	}
}

func checkHistoryLabels(t *testing.T, result historyResult, labels ...string) {
	t.Helper()
	cmd := &cobra.Command{}
	var output bytes.Buffer
	cmd.SetOut(&output)
	if err := renderHistory(cmd, result); err != nil {
		t.Fatal(err)
	}
	for _, label := range labels {
		if !strings.Contains(output.String(), label) {
			t.Fatalf("expected %s in %s", label, output.String())
		}
	}
	if strings.Contains(output.String(), "轮替前数据库") || result.Action == "rehearse" && strings.Contains(output.String(), "原库回收") {
		t.Fatal(output.String())
	}
}

func TestDiagnosticTimeWindow(t *testing.T) {
	t.Parallel()
	now := time.Now()
	d := Diagnosis{Status: "ok", Collections: []store.Run{{Module: "fabric", ID: "first"}}, Steps: []DiagnosticStep{
		{Module: "fabric", Collection: "first", ObservedAt: now},
		{Module: "wireless", Collection: "second", ObservedAt: now.Add(-joinWindow)},
		{Module: "baseline", Collection: "third", ObservedAt: now.Add(-time.Hour)},
	}}
	d.validateTimes()
	if d.Status != "ok" {
		t.Fatal(d.Gaps)
	}
	d.Steps[1].ObservedAt = now.Add(-5*time.Minute - time.Nanosecond)
	d.validateTimes()
	if d.Status != "partial" || len(d.Gaps) != 1 || d.Gaps[0] != "runtime_time_skew" {
		t.Fatal(d.Gaps)
	}
	d.Steps[0].Collection = "other"
	d.validateTimes()
	if len(d.Gaps) != 2 || !canRefresh("mixed_collection") {
		t.Fatal(d.Gaps)
	}
}
