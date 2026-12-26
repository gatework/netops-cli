package migration

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/device"
	store "github.com/gatework/netops/store/environment"
	history "github.com/gatework/swtele/adapter/sqlite"
)

//go:embed history.sql
var historySQL string

//go:embed history_views.sql
var historyViews string

const historyDeviceMapping = "CREATE TABLE migration_swtele_devices(model_id TEXT PRIMARY KEY,device_key TEXT NOT NULL REFERENCES devices)"

func projectHistory(ctx context.Context, db *store.DB) error {
	return db.Write(ctx, func(tx *sql.Tx) error {
		var present bool
		const hasHistory = `SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table'
			AND name IN ('hist_batch','history_schema','ledger_history'))`
		if err := tx.QueryRowContext(ctx, hasHistory).Scan(&present); err != nil || !present {
			return err
		}
		if err := history.InstallArchiveSchema(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, historyDeviceMapping); err != nil {
			return fmt.Errorf("migration: device mapping: %w", err)
		}
		if err := historyDevices(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, historyViews+historySQL); err != nil {
			return fmt.Errorf("migration: Swtele history: %w", err)
		}
		if err := history.RegisterHistoryViews(ctx, tx); err != nil {
			return err
		}
		return store.RegisterProjection(ctx, tx, "v1_swtele_addresses", "collection_id TEXT", "device_key TEXT", "dimension TEXT", "coverage TEXT", "sampled INTEGER", "ip TEXT", "mac TEXT", "port TEXT", "vlan INTEGER", "vrf TEXT", "kind TEXT", "remote TEXT", "incomplete INTEGER")
	})
}

func historyDevices(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, "SELECT id,json_extract(CAST(model AS TEXT),'$.identity') FROM hist_device ORDER BY id")
	if err != nil {
		return fmt.Errorf("migration: read device identities: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var data []byte
		if err := rows.Scan(&id, &data); err != nil {
			return fmt.Errorf("migration: device identity: %w", err)
		}
		var d device.Device
		if err := json.Unmarshal(data, &d); err != nil {
			return fmt.Errorf("migration: decode device: %w", err)
		}
		d = d.Normalize()
		if err := d.Validate(); err != nil {
			return err
		}
		if d.Labels == nil {
			d.Labels = map[string]string{}
		}
		labels, err := json.Marshal(d.Labels)
		if err != nil {
			return fmt.Errorf("migration: device labels: %w", err)
		}
		key := cache.DeviceKey(d, d.Labels["view"])
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO devices VALUES(?,?,?,?,?,?,?,?,?,?,?)", key, d.ID, d.Mgmt.String(), d.Platform, d.Labels["view"], d.Name, d.Site, d.Role, d.Vendor, d.Model, string(labels)); err != nil {
			return fmt.Errorf("migration: save device: %w", err)
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO migration_swtele_devices VALUES(?,?)", id, key); err != nil {
			return fmt.Errorf("migration: map device: %w", err)
		}
	}
	return errors.Join(rows.Err())
}
