package migration

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	store "github.com/gatework/netops/store/environment"
	"github.com/gatework/swtele/ledger"
)

func TestPartialHistoryRequiresRebuild(t *testing.T) {
	t.Parallel()
	for _, table := range []string{"history_schema", "ledger_history", "hist_batch"} {
		t.Run(table, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			db, err := store.OpenWriter(ctx, filepath.Join(t.TempDir(), "lab.sqlite"), "lab")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := db.Write(ctx, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, "CREATE TABLE "+table+"(version INTEGER)")
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if err := projectHistory(ctx, db); !errors.Is(err, ledger.ErrRebuildRequired) {
				t.Fatalf("incomplete schema: %v", err)
			}
		})
	}
}
