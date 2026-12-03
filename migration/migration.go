// Package migration imports historical Gatework layouts into a staged environment database.
package migration

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gatework/netops/store/disk"
	store "github.com/gatework/netops/store/environment"
)

// Source totals the regular files inventoried under one module root.
type Source struct {
	Module string `json:"module"`
	Files  int    `json:"files"`
	Bytes  int64  `json:"bytes"`
}

// Report describes source conflicts, publication and completed evidence renames.
type Report struct {
	Environment string   `json:"environment"`
	Database    string   `json:"database"`
	Sources     []Source `json:"sources"`
	Captures    int      `json:"capture_directories"`
	TextFiles   int      `json:"legacy_outputs"`
	Renamed     int      `json:"renamed"`
	Issues      []string `json:"issues"`
	Published   bool     `json:"published"`
}
type entry struct {
	module, rel string
	info        fs.FileInfo
}
type inventory struct {
	files    []entry
	captures []string
	sqlite   string
}

var modules = []string{"baseline", "fabric", "firemon", "wireless", "swtele", "expect", "netops", "bam"}

// Scan the selected environment. Unscoped, pre-environment layouts belong to default.
func scan(ctx context.Context, root, name string) (inventory, Report, error) {
	s := sourceScan{root: root, report: Report{Environment: name, Issues: []string{}}, dirs: map[string]bool{}}
	path, err := store.Path(root, name)
	if err != nil {
		return s.inv, s.report, err
	}
	s.report.Database = path
	if name == "default" {
		for _, module := range modules {
			if err := s.walk(ctx, module, module); err != nil {
				return s.inv, s.report, err
			}
		}
	}
	if err := s.walk(ctx, filepath.Join("environments", name), "environment"); err != nil {
		return s.inv, s.report, err
	}
	for dir := range s.dirs {
		s.inv.captures = append(s.inv.captures, dir)
	}
	slices.Sort(s.inv.captures)
	s.report.Captures = len(s.dirs)
	return s.inv, s.report, nil
}

type sourceScan struct {
	root   string
	inv    inventory
	report Report
	dirs   map[string]bool
}

func (s *sourceScan) walk(ctx context.Context, base, module string) error {
	full := filepath.Join(s.root, base)
	info, err := os.Lstat(full)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("unsupported source directory %s", base)
	}
	src := Source{Module: module}
	err = filepath.WalkDir(full, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".locks" {
				return filepath.SkipDir
			}
			return nil
		}
		return s.file(ctx, path, d, &src)
	})
	if src.Files > 0 {
		s.report.Sources = append(s.report.Sources, src)
	}
	return err
}

func (s *sourceScan) file(ctx context.Context, path string, d fs.DirEntry, src *Source) error {
	rel, err := filepath.Rel(s.root, path)
	if err != nil {
		return err
	}
	if strings.HasSuffix(rel, ".lock") || strings.HasSuffix(rel, "-shm") {
		return nil
	}
	if d.Type()&fs.ModeSymlink != 0 {
		s.report.Issues = append(s.report.Issues, "symbolic_link:"+rel)
		return nil
	}
	info, err := d.Info()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		s.report.Issues = append(s.report.Issues, "special_file:"+rel)
		return nil
	}
	src.Files++
	src.Bytes += info.Size()
	s.inv.files = append(s.inv.files, entry{src.Module, rel, info})
	if filepath.Base(path) == "swtele.db" {
		if s.inv.sqlite != "" {
			s.report.Issues = append(s.report.Issues, "multiple_swtele_databases:"+rel)
		} else {
			s.inv.sqlite = rel
		}
	}
	switch filepath.Ext(rel) {
	case ".output":
		s.report.TextFiles++
		issue, err := checkLegacyOutput(ctx, path, info)
		if err != nil {
			return err
		}
		if issue != "" {
			s.report.Issues = append(s.report.Issues, issue+":"+rel)
		}
		if issue == "" || issue == "name_conflict" {
			s.dirs[filepath.Dir(rel)] = true
		}
	case ".txt":
		if captureSidecar(path) == "" {
			s.dirs[filepath.Dir(rel)] = true
		}
	}
	return nil
}

func captureSidecar(path string) string {
	if _, err := netip.ParseAddr(filepath.Base(filepath.Dir(path))); err != nil {
		return "unknown_device"
	}
	sidecar, err := os.Lstat(strings.TrimSuffix(path, filepath.Ext(path)) + ".json")
	if err != nil || !sidecar.Mode().IsRegular() {
		return "missing_sidecar"
	}
	return ""
}

func checkLegacyOutput(ctx context.Context, path string, info fs.FileInfo) (string, error) {
	if issue := captureSidecar(path); issue != "" {
		return issue, nil
	}
	txt := strings.TrimSuffix(path, ".output") + ".txt"
	dest, err := os.Lstat(txt)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !dest.Mode().IsRegular() || dest.Size() != info.Size() {
		return "name_conflict", nil
	}
	oldHash, err := digest(ctx, path)
	if err != nil {
		return "", err
	}
	newHash, err := digest(ctx, txt)
	if err != nil {
		return "", err
	}
	if oldHash != newHash {
		return "name_conflict", nil
	}
	return "", nil
}

func digest(ctx context.Context, path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sum := sha256.New()
	buf := make([]byte, 64<<10)
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := f.Read(buf)
		sum.Write(buf[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// Run inventories on dry-run, and otherwise verifies the new database before
// publishing it and resuming individually journalled no-clobber renames.
func Run(ctx context.Context, root, name string, preview bool) (Report, error) {
	inv, r, err := scan(ctx, root, name)
	if err != nil || preview {
		return r, err
	}
	if len(r.Issues) > 0 {
		return r, errors.New("migration: resolve source conflicts before migration")
	}
	if len(inv.files) == 0 {
		return r, errors.New("migration: no legacy data")
	}
	lock, err := disk.Lock(ctx, filepath.Join(root, "."+name+"-migration.lock"), 0)
	if err != nil {
		return r, err
	}
	defer lock.Close()
	existing, err := os.Lstat(r.Database)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return r, err
	}
	if existing != nil {
		var tables int
		if err := store.Read(ctx, r.Database, func(db *sql.DB) error {
			return db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN ('migration_files','migration_sources','migration_renames','migration_bodies')").Scan(&tables)
		}); err != nil {
			return r, err
		}
		if tables != 0 && tables != 4 {
			return r, errors.New("migration: incomplete existing migration journal")
		}
		if tables == 4 {
			if err := verifySources(ctx, root, r.Database, inv); err != nil {
				return r, err
			}
			return replay(ctx, root, r, false)
		}
	}
	if err := publishInventory(ctx, root, name, r, inv, existing); err != nil {
		return r, err
	}
	return replay(ctx, root, r, false)
}

func publishInventory(ctx context.Context, root, name string, r Report, inv inventory, existing fs.FileInfo) error {
	stage, err := os.MkdirTemp(root, ".migration-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	path := filepath.Join(stage, "environment.sqlite")
	var db *store.DB
	if inv.sqlite != "" {
		if err = store.BackupDatabase(ctx, filepath.Join(root, inv.sqlite), path); err != nil {
			return err
		}
		db, err = store.Adopt(ctx, path, name)
	} else {
		db, err = store.OpenWriter(ctx, path, name)
	}
	if err != nil {
		return err
	}
	if err = importInventory(ctx, root, db, inv); err != nil {
		return errors.Join(err, db.Close())
	}
	if err = db.Close(); err != nil {
		return err
	}
	fresh, check, err := scan(ctx, root, name)
	if err != nil {
		return err
	}
	if len(check.Issues) > 0 || !slices.EqualFunc(inv.files, fresh.files, func(a, b entry) bool {
		return a.rel == b.rel && os.SameFile(a.info, b.info) && a.info.Size() == b.info.Size() && a.info.ModTime().Equal(b.info.ModTime())
	}) {
		return errors.New("migration: source changed during import")
	}
	if err := checkIntegrity(ctx, path); err != nil {
		return err
	}
	if existing != nil {
		current, err := os.Lstat(r.Database)
		if err != nil {
			return err
		}
		if !os.SameFile(existing, current) {
			return errors.New("migration: destination changed during import")
		}
		return mergeStage(ctx, path, r.Database, name)
	}
	// Linking publishes only to an absent destination. A concurrent creator keeps its file.
	if err := os.Link(path, r.Database); err != nil {
		return err
	}
	return disk.SyncDir(root)
}

func checkIntegrity(ctx context.Context, path string) error {
	return store.Read(ctx, path, func(db *sql.DB) error {
		var result string
		if err := db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&result); err != nil {
			return err
		}
		if result != "ok" {
			return errors.New("migration: database integrity check failed")
		}
		var n int
		if err := db.QueryRowContext(ctx, "select count(*) from pragma_foreign_key_check").Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return errors.New("migration: foreign key violation")
		}
		return nil
	})
}

type rename struct {
	old, new, sha string
	keepNew       bool
}

func pendingRenames(ctx context.Context, path string, reverse bool) ([]rename, error) {
	var list []rename
	err := store.Read(ctx, path, func(db *sql.DB) error {
		rows, err := db.QueryContext(ctx, "SELECT old_path,new_path,sha256,new_existed FROM migration_renames WHERE done=? ORDER BY old_path", reverse)
		if err != nil {
			return fmt.Errorf("migration: read rename journal: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var item rename
			if err := rows.Scan(&item.old, &item.new, &item.sha, &item.keepNew); err != nil {
				return err
			}
			list = append(list, item)
		}
		return rows.Err()
	})
	return list, err
}

func replay(ctx context.Context, root string, r Report, reverse bool) (Report, error) {
	list, err := pendingRenames(ctx, r.Database, reverse)
	if err != nil {
		return r, err
	}
	r.Published = true
	if len(list) == 0 {
		return r, nil
	}
	db, err := store.OpenWriter(ctx, r.Database, r.Environment)
	if err != nil {
		return r, err
	}
	defer db.Close()
	for _, item := range list {
		if err := item.apply(ctx, root, reverse); err != nil {
			return r, err
		}
		if err := db.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "UPDATE migration_renames SET done=? WHERE old_path=?", !reverse, item.old)
			return err
		}); err != nil {
			return r, err
		}
		r.Renamed++
	}
	return r, nil
}

func (item rename) apply(ctx context.Context, root string, reverse bool) error {
	if !filepath.IsLocal(item.old) || !strings.HasSuffix(item.old, ".output") || item.new != strings.TrimSuffix(item.old, ".output")+".txt" {
		return errors.New("migration: unsafe rename entry")
	}
	// Old and new have the same validated parent, including a resumed rename.
	dir := filepath.Join(root, filepath.Dir(item.old))
	if err := checkDirectory(root, dir); err != nil {
		return err
	}
	old, dest := filepath.Join(root, item.old), filepath.Join(root, item.new)
	if reverse {
		old, dest = dest, old
	}
	oldOK, err := matchesDigest(ctx, old, item.sha)
	if err != nil {
		return err
	}
	newOK, err := matchesDigest(ctx, dest, item.sha)
	if err != nil {
		return err
	}
	if !oldOK && !newOK {
		return fmt.Errorf("migration: missing source %s", item.old)
	}
	if !newOK {
		if err := os.Link(old, dest); err != nil {
			return err
		}
		if err := disk.SyncDir(dir); err != nil {
			return err
		}
	}
	if oldOK && !(reverse && item.keepNew) {
		if err := os.Remove(old); err != nil {
			return err
		}
		return disk.SyncDir(dir)
	}
	return nil
}

func checkDirectory(root, dir string) error {
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	base, err := filepath.EvalSymlinks(root)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(base, resolved)
	if err != nil || !filepath.IsLocal(rel) {
		return errors.New("migration: directory moved outside source")
	}
	return nil
}

func matchesDigest(ctx context.Context, path, want string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, errors.New("migration: unexpected file type")
	}
	sha, err := digest(ctx, path)
	if err != nil {
		return false, err
	}
	if sha != want {
		return false, fmt.Errorf("migration: content changed: %s", filepath.Base(path))
	}
	return true, nil
}

func sourceModule(rel string) string {
	p := strings.Split(filepath.ToSlash(rel), "/")
	if len(p) > 3 && p[0] == "environments" && p[2] == "tools" {
		return p[3]
	}
	return cmp.Or(p[0], "environment")
}

// RollbackNames restores only the recorded legacy names after verifying their
// contents. The database remains available, including any post-migration data.
func RollbackNames(ctx context.Context, root, name string) (Report, error) {
	path, err := store.Path(root, name)
	r := Report{Environment: name, Database: path, Issues: []string{}}
	if err != nil {
		return r, err
	}
	if _, err := os.Lstat(path); err != nil {
		return r, err
	}
	lock, err := disk.Lock(ctx, filepath.Join(root, "."+name+"-migration.lock"), 0)
	if err != nil {
		return r, err
	}
	defer lock.Close()
	return replay(ctx, root, r, true)
}

// verifySources refuses an idempotent success when data was added or changed
// after cutover. A journalled move may have either name after a crash.
func verifySources(ctx context.Context, root, path string, inv inventory) error {
	expected := map[string]string{}
	renamed := map[string]string{}
	err := store.Read(ctx, path, func(db *sql.DB) error {
		if err := loadManifest(ctx, db, "SELECT path,sha256 FROM migration_files UNION ALL SELECT path,sha256 FROM migration_sources", expected); err != nil {
			return err
		}
		return loadManifest(ctx, db, "SELECT new_path,old_path FROM migration_renames", renamed)
	})
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, f := range inv.files {
		original := f.rel
		if old, ok := renamed[f.rel]; ok {
			original = old
		}
		sha, ok := expected[original]
		if !ok {
			return fmt.Errorf("migration: unimported source %s", f.rel)
		}
		got, err := digest(ctx, filepath.Join(root, f.rel))
		if err != nil {
			return err
		}
		if sha != got {
			return fmt.Errorf("migration: source changed %s", f.rel)
		}
		seen[f.rel], seen[original] = true, true
	}
	for name := range expected {
		if !seen[name] {
			return fmt.Errorf("migration: missing source %s", name)
		}
	}
	return nil
}

func loadManifest(ctx context.Context, db *sql.DB, query string, destination map[string]string) error {
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return fmt.Errorf("migration: read manifest: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return err
		}
		destination[key] = value
	}
	return rows.Err()
}
