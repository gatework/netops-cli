package suite

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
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
	h := store.Hold{Kind: "plan", Owner: "lab-test", CollectionID: "old"}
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
	}
	if got := run("release", ""); got.Summary.Candidates != 1 {
		t.Fatal(got)
	}
	backup := filepath.Join(root, "before.sqlite")
	if got := run("rehearse", backup); got.Summary.Removed != 1 || got.Backup == nil {
		t.Fatal(got)
	}
	if got := run("verify", ""); got.Summary.Collections != 2 || got.Summary.Candidates != 1 {
		t.Fatal(got)
	}
	if _, err := manageHistory(ctx, path, "lab", "prune", p, h, backup, "", now); !errors.Is(err, os.ErrExist) {
		t.Fatal("backup overwrite", err)
	}
	if got, err := rotateHistory(ctx, path, "lab", p, now); err != nil || got.Summary.Removed != 1 || got.Backup == nil || store.VerifyHistory(ctx, got.Backup.File, "lab") != nil {
		t.Log(err)
		t.Fatal(got)
	}
	if got := run("status", ""); got.Summary.Collections != 1 || got.Summary.Candidates != 0 {
		t.Fatal(got)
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
