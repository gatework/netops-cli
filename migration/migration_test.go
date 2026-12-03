package migration_test

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"database/sql"

	"github.com/gatework/netops-cli/migration"
	"github.com/gatework/netops/capture"
	store "github.com/gatework/netops/store/environment"
	"github.com/gatework/netops/store/snapshot"
)

func TestLegacyRenameReplayAndRestore(t *testing.T) {
	t.Parallel()
	for _, existing := range []bool{false, true} {
		name := "single"
		if existing {
			name = "coexisting"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			addr := netip.MustParseAddr("192.0.2.3")
			dir := filepath.Join(root, "fabric", addr.String())
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			observation := capture.Capture{Host: addr, Outputs: []capture.Output{{Command: "show clock", Raw: "fixture", RecordedAt: time.Date(2020, 1, 2, 2, 0, 0, 0, time.UTC)}}}
			if err := snapshot.WriteDir(t.Context(), dir, observation); err != nil {
				t.Fatal(err)
			}
			files, err := filepath.Glob(filepath.Join(dir, "*.txt"))
			if err != nil || len(files) != 1 {
				t.Fatal(files, err)
			}
			txt := files[0]
			old := strings.TrimSuffix(txt, ".txt") + ".output"
			if err := os.Rename(txt, old); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(txt, []byte("conflict"), 0600); err != nil {
				t.Fatal(err)
			}
			report, err := migration.Run(t.Context(), root, "default", true)
			if err != nil || len(report.Issues) != 1 || report.Published {
				t.Fatal(report, err)
			}
			if _, err = migration.Run(t.Context(), root, "default", false); err == nil {
				t.Fatal("conflicting text was admitted")
			}
			if _, err = os.Stat(report.Database); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("unexpected database", err)
			}
			if err = os.Remove(txt); err != nil {
				t.Fatal(err)
			}
			if existing {
				if err := store.IndexChange(t.Context(), root, "default", "netops", "existing-plan", "", ""); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(txt, []byte("fixture"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			report, err = migration.Run(t.Context(), root, "default", false)
			if err != nil || !report.Published || report.Renamed != 1 {
				t.Fatal(report, err)
			}
			verify := func(path string) {
				t.Helper()
				body, err := os.ReadFile(path)
				if err != nil || string(body) != "fixture" {
					t.Fatalf("wrong content %s: %v", path, err)
				}
			}
			verify(txt)
			if existing {
				if err := store.Read(t.Context(), report.Database, func(db *sql.DB) error {
					var count int
					err := db.QueryRowContext(t.Context(), "SELECT count(*) FROM v1_plans WHERE plan_id='existing-plan'").Scan(&count)
					if count != 1 && err == nil {
						return errors.New("lost existing plan")
					}
					return err
				}); err != nil {
					t.Fatal(err)
				}
			}
			report, err = migration.Run(t.Context(), root, "default", false)
			if err != nil || report.Renamed != 0 {
				t.Fatal(report, err)
			}
			report, err = migration.RollbackNames(t.Context(), root, "default")
			if err != nil || report.Renamed != 1 {
				t.Fatal(report, err)
			}
			verify(old)
			if existing {
				verify(txt)
			} else if _, err = os.Stat(txt); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal(err)
			}
			if err = os.WriteFile(old, []byte("changed"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err = migration.Run(t.Context(), root, "default", false); err == nil {
				t.Fatal("unexpected success after source change")
			}
		})
	}
}
