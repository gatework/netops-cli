package suite

import (
	"database/sql"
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

func TestHistoryLegacyMaintenanceNoStaging(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, ddl  string
		candidates int
	}{
		{"v2_empty", "ALTER TABLE private_config_samples_v3 RENAME TO private_config_samples_v2", 0},
		{"v2_candidates", "ALTER TABLE private_config_samples_v3 RENAME TO private_config_samples_v2", 1},
		{"v1", "ALTER TABLE private_config_samples_v3 RENAME TO private_config_samples_v1; DROP TABLE private_config_cutoff_v2", 0},
		{"unindexed", "DROP TABLE private_config_samples_v3; DROP TABLE private_config_cutoff_v2", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			now := time.Now().UTC()
			path := filepath.Join(t.TempDir(), "lab.sqlite")
			db, err := store.OpenWriter(ctx, path, "lab")
			if err != nil {
				t.Fatal(err)
			}
			if tc.candidates > 0 {
				d := device.Device{ID: "leaf", Mgmt: netip.MustParseAddr("192.0.2.7")}
				for i, id := range []string{"old", "new"} {
					at := now.AddDate(0, 0, 90*(i-1))
					c := store.Collection{Module: "fabric", ID: id, Started: at, Finished: at, Devices: []store.Member{{Device: d, Receipt: cache.Receipt{Device: d, Source: cache.SourceUnavailable, Failure: failure.CodeIncomplete}}}}
					if err = db.Save(ctx, c); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err = db.Write(ctx, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, "DROP TABLE private_config_pending_v3;"+tc.ddl)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if err = db.Close(); err != nil {
				t.Fatal(err)
			}
			if tc.name == "v2_empty" || tc.name == "v2_candidates" {
				status, err := manageHistory(ctx, path, "lab", "status", defaultRetention(), store.Hold{}, "", "", now)
				if err != nil || status.Summary.Candidates != tc.candidates {
					t.Fatal(err, status)
				}
				if _, err = store.ConfigurationVersions(ctx, path, "lab", device.Selector{}, 3); err != nil {
					t.Fatal(err)
				}
			}
			checkLegacyNoStaging(t, path, now)
		})
	}
}

func checkLegacyNoStaging(t *testing.T, path string, now time.Time) {
	t.Helper()
	ctx := t.Context()
	dir := filepath.Dir(path)
	check := func(action, output string, err error) {
		t.Helper()
		if !errors.Is(err, store.ErrConfigIndexMissing) {
			t.Errorf("%s: expected index refusal, got %v", action, err)
		}
		if _, err := os.Lstat(output); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s created %s: %v", action, output, err)
		}
	}
	for _, act := range []string{"prune", "rehearse"} {
		backup := filepath.Join(dir, act+".sqlite")
		_, err := manageHistory(ctx, path, "lab", act, defaultRetention(), store.Hold{}, backup, "", now)
		check(act, backup, err)
	}
	backup := filepath.Join(dir, "compact.sqlite")
	_, err := store.CompactHistory(ctx, path, "lab", backup)
	check("compact", backup, err)
	_, err = rotateHistory(ctx, path, "lab", defaultRetention(), now)
	check("maintain", filepath.Join(dir, ".retention"), err)
}
