package migration

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"

	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	nstore "github.com/gatework/netops/store"
	"github.com/gatework/netops/store/disk"
	store "github.com/gatework/netops/store/environment"
	"github.com/gatework/netops/store/snapshot"
	"github.com/gatework/swtele/adapter/observations"
	"github.com/gatework/swtele/overlay"
)

const migrationSchema = `CREATE TABLE migration_files(path TEXT PRIMARY KEY,module TEXT NOT NULL,sha256 TEXT NOT NULL,bytes INTEGER NOT NULL,mtime TEXT NOT NULL);
 CREATE TABLE migration_bodies(sha256 TEXT PRIMARY KEY,body BLOB NOT NULL);
 CREATE TABLE migration_renames(old_path TEXT PRIMARY KEY,new_path TEXT NOT NULL,sha256 TEXT NOT NULL,done INTEGER NOT NULL DEFAULT 0, new_existed INTEGER NOT NULL);
 CREATE TABLE migration_sources(path TEXT PRIMARY KEY,sha256 TEXT NOT NULL);`

func importInventory(ctx context.Context, root string, db *store.DB, inv inventory) error {
	if err := db.Write(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, migrationSchema); return err }); err != nil {
		return err
	}
	captures := map[string]bool{}
	for _, dir := range inv.captures {
		captures[dir] = true
		if err := importCapture(ctx, root, dir, db); err != nil {
			return fmt.Errorf("migration: %s: %w", dir, err)
		}
	}
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		for _, f := range inv.files {
			if err := archiveFile(ctx, tx, root, inv.sqlite, captures, f); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	for _, f := range inv.files {
		if err := importTranscript(ctx, db, root, f); err != nil {
			return err
		}
		if sourceModule(f.rel) == "baseline" && filepath.Base(filepath.Dir(f.rel)) == "issued" {
			body, _, err := disk.ReadFile(ctx, filepath.Join(root, f.rel), 256)
			if err != nil {
				return err
			}
			id := string(body)
			if evidence.Digest(id).Valid() && nstore.Name(id) == filepath.Base(f.rel) {
				if err := db.SaveChange(ctx, store.Plan{ID: id, Module: "baseline", Status: "issued"}, nil); err != nil {
					return err
				}
			}
		}
	}
	if inv.sqlite != "" {
		return projectHistory(ctx, db)
	}
	return nil
}

func importCapture(ctx context.Context, root, dir string, db *store.DB) error {
	captured, err := snapshot.ReadLegacyDir(ctx, filepath.Join(root, dir), nil)
	if err != nil {
		return err
	}
	module := sourceModule(dir)
	platform := ""
	switch module {
	case "fabric":
		platform = "cisco_nxos"
	case "wireless":
		platform = "h3c"
	}
	dev := device.Device{Mgmt: captured.Host, Platform: platform}.Normalize()
	key := cache.DeviceKey(dev, "")
	if captured.DeviceKey != "" && captured.DeviceKey != key {
		return errors.New("device identity needs inventory mapping")
	}
	hash := evidence.NewHasher("legacy-collection").String("source", dir)
	var first, last time.Time
	for _, o := range captured.Outputs {
		hash.String("command", o.Command).String("digest", string(o.Digest())).String("at", o.RecordedAt.UTC().Format(time.RFC3339Nano))
		if !o.RecordedAt.IsZero() && (first.IsZero() || o.RecordedAt.Before(first)) {
			first = o.RecordedAt
		}
		if o.RecordedAt.After(last) {
			last = o.RecordedAt
		}
	}
	id := string(hash.Sum())
	c := store.Collection{ID: id, Module: module, Started: first, Finished: last, Devices: []store.Member{{Device: dev, Capture: captured, Receipt: cache.Receipt{Device: dev, Source: cache.SourceStored, Stored: true}}}}
	if module == "wireless" || module == "fabric" {
		s := overlay.Snapshot{Kind: overlay.Kind(module), Origin: dir}
		observations.AppendDevice(ctx, &s, captured)
		for _, e := range s.Evidence {
			c.Devices[0].Receipt.Dimensions = append(c.Devices[0].Receipt.Dimensions, cache.DimensionReceipt{Dimension: e.Dimension, Status: e.Status, Source: cache.SourceStored, ObservedAt: e.At})
		}
		addBindings(&c, key, s.Bindings)
	}
	return db.Save(ctx, c)
}

// importTranscript reads the recorder's own date/label/time/session layout.
// A different naming scheme stays in the private archive with its original bytes.
func importTranscript(ctx context.Context, db *store.DB, root string, f entry) error {
	if sourceModule(f.rel) != "expect" {
		return nil
	}
	ext := filepath.Ext(f.rel)
	if ext != ".cast" && ext != ".log" && ext != ".jsonl" {
		return nil
	}
	base := strings.TrimSuffix(filepath.Base(f.rel), ext)
	last := strings.LastIndexByte(base, '_')
	if last < 1 {
		return nil
	}
	prefix, session := base[:last], base[last+1:]
	mid := strings.LastIndexByte(prefix, '_')
	if mid < 1 || session == "" {
		return nil
	}
	started, err := time.ParseInLocation("2006-01-02 150405", filepath.Base(filepath.Dir(f.rel))+" "+prefix[mid+1:], time.Local)
	if err != nil {
		return nil //nolint:nilerr // Non-recorder filenames are retained in the private source archive.
	}
	file, err := os.Open(filepath.Join(root, f.rel))
	if err != nil {
		return err
	}
	err = db.ImportTranscript(ctx, store.Transcript{Module: "expect", Session: session, Label: prefix[:mid], Format: ext[1:], Started: started}, file)
	return errors.Join(err, file.Close())
}

func archiveFile(ctx context.Context, tx *sql.Tx, root, sqlite string, captures map[string]bool, f entry) error {
	if f.rel == sqlite || strings.HasSuffix(f.rel, "-wal") && strings.TrimSuffix(f.rel, "-wal") == sqlite {
		hash, err := digest(ctx, filepath.Join(root, f.rel))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO migration_sources VALUES(?,?)", f.rel, hash); err != nil {
			return err
		}
		return nil
	}
	body, sha, err := disk.ReadFile(ctx, filepath.Join(root, f.rel), 128<<20)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO migration_files VALUES(?,?,?,?,?)", f.rel, f.module, sha, len(body), f.info.ModTime().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	var existing int
	if captures[filepath.Dir(f.rel)] {
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM bodies WHERE digest=?)", sha).Scan(&existing); err != nil {
			return err
		}
	}
	if existing == 0 {
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO migration_bodies VALUES(?,?)", sha, body); err != nil {
			return err
		}
	}
	if stem, legacy := strings.CutSuffix(f.rel, ".output"); legacy {
		newPath := stem + ".txt"
		_, statErr := os.Lstat(filepath.Join(root, newPath))
		_, err = tx.ExecContext(ctx, "INSERT INTO migration_renames(old_path,new_path,sha256,new_existed) VALUES(?,?,?,?)", f.rel, newPath, sha, statErr == nil)
		if err != nil {
			return err
		}
	}
	return nil
}

func addBindings(c *store.Collection, key string, bindings []overlay.Binding) {
	for _, b := range bindings {
		if !b.Status.Usable() {
			continue
		}
		loc := cmp.Or(b.AP, b.Port)
		if loc == "" && b.Remote.IsValid() {
			loc = b.Remote.String()
		}
		if loc == "" {
			continue
		}
		var subjects []string
		if b.IP.IsValid() {
			subjects = append(subjects, b.IP.Unmap().String())
		}
		if m, err := net.ParseMAC(b.MAC); err == nil {
			subjects = append(subjects, m.String())
		}
		for _, subject := range subjects {
			c.Locations = append(c.Locations, store.Location{DeviceKey: key, Subject: subject, Location: loc, Kind: string(b.Dimension), ObservedAt: b.At})
		}
	}
}
