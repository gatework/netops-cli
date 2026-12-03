package migration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	store "github.com/gatework/netops/store/environment"
	"github.com/gatework/swtele/adapter/catalog"
	"github.com/gatework/swtele/adapter/observations"
	history "github.com/gatework/swtele/adapter/sqlite"
)

// mergeStage installs a verified staged import in an already active environment.
// It never replaces an open database file. All rows and the rename journal become
// visible at one commit, or the existing environment remains intact.
func mergeStage(ctx context.Context, stage, destination, name string) (err error) {
	db, err := store.OpenWriter(ctx, destination, name)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	return db.Write(ctx, func(tx *sql.Tx) error {
		uri := url.URL{Scheme: "file", Path: stage, RawQuery: "mode=ro&immutable=1"}
		if _, err := tx.ExecContext(ctx, "ATTACH DATABASE ? AS staged", uri.String()); err != nil {
			return fmt.Errorf("migration: attach stage: %w", err)
		}
		var source string
		if err := tx.QueryRowContext(ctx, "SELECT environment FROM staged.metadata WHERE private=1").Scan(&source); err != nil {
			return fmt.Errorf("migration: identify stage: %w", err)
		}
		if source != name {
			return errors.New("migration: environment identity mismatch")
		}
		if _, err := tx.ExecContext(ctx, migrationSchema); err != nil {
			return fmt.Errorf("migration: create journal: %w", err)
		}
		if _, err := tx.ExecContext(ctx, "PRAGMA defer_foreign_keys=ON"); err != nil {
			return fmt.Errorf("migration: defer links: %w", err)
		}
		if err := mergeDomains(ctx, tx); err != nil {
			return err
		}
		if err := mergeDevices(ctx, tx); err != nil {
			return err
		}
		tables := "collections members coverage observations bodies private_outputs private_members collection_hash locations findings plans attempts public_projections migration_files migration_bodies migration_sources migration_renames"
		for table := range strings.FieldsSeq(tables) {
			if err := mergeTable(ctx, tx, table); err != nil {
				return err
			}
		}
		if err := mergeTranscripts(ctx, tx); err != nil {
			return err
		}
		var violations int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM pragma_foreign_key_check").Scan(&violations); err != nil {
			return fmt.Errorf("migration: check merged links: %w", err)
		}
		if violations != 0 {
			return errors.New("migration: merged data violates a foreign key")
		}
		return nil
	})
}

func mergeDomains(ctx context.Context, tx *sql.Tx) error {
	for _, domain := range []struct {
		root    string
		install func(context.Context, *sql.Tx) error
		tables  string
	}{
		{"hist_batch", history.InstallArchiveSchema, "history_schema hist_batch hist_device hist_table hist_identity hist_member hist_address hist_port hist_sample hist_day hist_change hist_risk hist_endpoint hist_endpoint_revision hist_route_model hist_route_set hist_route_table hist_route_entry"},
		{"observation_snapshots", observations.InstallArchiveSchema, "observation_snapshots observation_publications observation_facts"},
		{"catalog_sources", catalog.InstallArchiveSchema, "catalog_sources inventory_source_devices catalog_objects catalog_managed_addresses"},
	} {
		var present bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM staged.sqlite_schema WHERE type='table' AND name=?)", domain.root).Scan(&present); err != nil {
			return fmt.Errorf("migration: inspect domain: %w", err)
		}
		if !present {
			continue
		}
		if err := domain.install(ctx, tx); err != nil {
			return err
		}
		if domain.root == "hist_batch" {
			if err := prepareHistoryMerge(ctx, tx); err != nil {
				return err
			}
			if err := history.RegisterHistoryViews(ctx, tx); err != nil {
				return err
			}
			domain.tables += " migration_swtele_devices"
		}
		for table := range strings.FieldsSeq(domain.tables) {
			if err := mergeTable(ctx, tx, table); err != nil {
				return err
			}
		}
	}
	return nil
}

var sqlName = regexp.MustCompile("^[a-z][a-z0-9_]*$")

func mergeTable(ctx context.Context, tx *sql.Tx, table string) error {
	// Use source column names to admit older schemas and omit generated columns.
	cols, err := mergeColumns(ctx, tx, table)
	if err != nil {
		return err
	}
	if len(cols) == 0 {
		return nil
	}
	names := strings.Join(cols, ",")
	var existing bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM main."+table+")").Scan(&existing); err != nil {
		return fmt.Errorf("migration: inspect %s: %w", table, err)
	}
	//nolint:gosec // Table names come from the fixed migration list; mergeColumns validates and quotes column identifiers.
	sql := "INSERT INTO main." + table + " (" + names + ") SELECT " + names + " FROM staged." + table
	if existing {
		sql += " WHERE true ON CONFLICT DO NOTHING"
	}
	if _, err := tx.ExecContext(ctx, sql); err != nil {
		return fmt.Errorf("migration: copy %s: %w", table, err)
	}
	if !existing {
		return nil
	}
	var mismatch bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT "+names+" FROM staged."+table+" EXCEPT SELECT "+names+" FROM main."+table+")").Scan(&mismatch); err != nil {
		return fmt.Errorf("migration: compare %s: %w", table, err)
	}
	if mismatch {
		return fmt.Errorf("migration: conflicting existing data in %s", table)
	}
	return nil
}

func mergeTranscripts(ctx context.Context, tx *sql.Tx) error {
	// stream is a per-file sequence. Resolve it through the recording identity.
	const keys = " USING(module,session_id,format,started_at) "
	var conflict bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM staged.private_transcripts s JOIN main.private_transcripts d"+keys+"WHERE s.label<>d.label OR s.sha256 IS NOT d.sha256)").Scan(&conflict); err != nil {
		return fmt.Errorf("migration: compare recordings: %w", err)
	}
	if conflict {
		return errors.New("migration: conflicting session recording")
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO main.private_transcripts(module,session_id,label,format,started_at,sha256)
 SELECT module,session_id,label,format,started_at,sha256 FROM staged.private_transcripts WHERE true ON CONFLICT DO NOTHING;
 INSERT INTO main.private_transcript_chunks SELECT d.stream,c.sequence,c.body FROM staged.private_transcript_chunks c JOIN staged.private_transcripts s USING(stream) JOIN main.private_transcripts d`+keys+`WHERE true ON CONFLICT DO NOTHING`)
	if err != nil {
		return fmt.Errorf("migration: merge recordings: %w", err)
	}
	return nil
}

func prepareHistoryMerge(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, historyDeviceMapping+";"+historyViews); err != nil {
		return fmt.Errorf("migration: install historical projections: %w", err)
	}

	return nil
}

func mergeColumns(ctx context.Context, tx *sql.Tx, table string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, "SELECT name FROM pragma_table_info(?, 'staged') ORDER BY cid", table)
	if err != nil {
		return nil, fmt.Errorf("migration: read columns: %w", err)
	}
	defer rows.Close()
	var cols []string
	for rows.Next() {
		var col string
		if err = rows.Scan(&col); err != nil {
			break
		}
		if !sqlName.MatchString(col) {
			err = errors.New("migration: invalid source column")
			break
		}
		cols = append(cols, "\""+col+"\"")
	}
	if err = errors.Join(err, rows.Err()); err != nil {
		return nil, err
	}

	return cols, nil
}

func mergeDevices(ctx context.Context, tx *sql.Tx) error {
	// Only the latest observation may update inventory labels for an existing identity.
	_, err := tx.ExecContext(ctx, `INSERT INTO main.devices SELECT * FROM staged.devices WHERE true
 ON CONFLICT(device_key) DO UPDATE SET name=excluded.name,site=excluded.site,role=excluded.role,vendor=excluded.vendor,model=excluded.model,labels=excluded.labels
 WHERE coalesce((SELECT observed_at FROM staged.device_clock WHERE device_key=excluded.device_key),'') >
 coalesce((SELECT observed_at FROM main.device_clock WHERE device_key=excluded.device_key),'');
 INSERT INTO main.device_clock SELECT * FROM staged.device_clock WHERE true ON CONFLICT(device_key) DO UPDATE SET observed_at=max(observed_at,excluded.observed_at)`)
	if err != nil {
		return fmt.Errorf("migration: merge device identities: %w", err)
	}
	return nil
}
