package netops

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/store/environment"
)

func managedRuntime(t *testing.T, root string) Runtime {
	t.Helper()
	return Runtime{Home: t.TempDir(), Environ: map[string]string{"GATEWORK_HOME": root}}
}

func commandJSON(t *testing.T, r Runtime, exit int, args ...string) string {
	t.Helper()
	var out, diag bytes.Buffer
	r.Out, r.Err = &out, &diag
	code := r.Run(t.Context(), append(args, "--json"))
	var doc struct {
		Schema string `json:"schema"`
	}
	if code != exit || json.Unmarshal(out.Bytes(), &doc) != nil || doc.Schema != "gatework.operation.v2" {
		t.Fatalf("%v: exit %d: %s / %s", args, code, diag.String(), out.String())
	}
	return out.String()
}

func TestLayoutInitAndRelocation(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	r := managedRuntime(t, root)
	r.Environ["GATEWORK_ENVIRONMENT"] = "lab"
	paths := commandJSON(t, r, 0, "settings", "paths", "--purpose", "changes")
	commandJSON(t, r, 2, "settings", "paths", "--transfer")
	if strings.Count(paths, "/data/changes/") != 6 || strings.Contains(paths, "/actions") {
		t.Fatal(paths)
	}
	if _, err := os.Stat(root); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("paths created root")
	}
	commandJSON(t, r, 0, "settings", "init")
	commandJSON(t, r, 0, "settings", "init")
	commandJSON(t, r, 0, "settings", "doctor")
	commandJSON(t, r, 0, "settings", "validate", "--all-environments")
	m := r.env().Paths("lab")
	body, err := os.ReadFile(m.ConfigFile())
	if err != nil || bytes.Contains(body, []byte(root)) {
		t.Fatal("nonportable settings", err)
	}
	for _, path := range []string{m.Database(), m.Changes(), m.Logs(), m.Cache()} {
		if _, err = os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("unused path created %s", path)
		}
	}
	if err = environment.IndexChange(t.Context(), r.env().DatabaseTarget("lab"), "lab", "netops", strings.Repeat("a", 64), "", ""); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(parent, "moved")
	if err = os.Rename(root, moved); err != nil {
		t.Fatal(err)
	}
	r.Environ["GATEWORK_HOME"] = moved
	got := commandJSON(t, r, 0, "settings", "show")
	m = r.env().Paths("")
	if strings.Contains(got, root) || !strings.Contains(got, m.Batches()) || !strings.Contains(got, m.Database()) {
		t.Fatal("stale references", got)
	}
	err = environment.Read(t.Context(), m.Database(), func(db *sql.DB) error {
		var module string
		if err := db.QueryRowContext(t.Context(), "SELECT module FROM plans").Scan(&module); err != nil {
			return err
		}
		if module != "netops" {
			t.Error(module)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestLayoutInitPreservesYAMLNullName(t *testing.T) {
	r := managedRuntime(t, filepath.Join(t.TempDir(), "root"))
	r.Environ["GATEWORK_ENVIRONMENT"] = "null"
	commandJSON(t, r, 0, "settings", "init")
	delete(r.Environ, "GATEWORK_ENVIRONMENT")
	l, err := bootstrap.ResolveLayout(r.env())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := l.Read(t.Context())
	if err != nil || settings.DefaultEnvironment != "null" {
		t.Fatalf("default environment = %q, %v", settings.DefaultEnvironment, err)
	}
}

func TestLayoutRejectsFileInPlaceOfSecretsDirectory(t *testing.T) {
	r := managedRuntime(t, filepath.Join(t.TempDir(), "root"))
	commandJSON(t, r, 0, "settings", "init")
	if err := os.Remove(filepath.Join(r.env().Paths("").Secrets(), "devices.env")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(r.env().Paths("").Secrets()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.env().Paths("").Secrets(), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	commandJSON(t, r, 2, "settings", "doctor")
	commandJSON(t, r, 2, "settings", "validate", "--all-environments")
	commandJSON(t, r, 2, "settings", "paths", "--transfer")
}

func TestLayoutDiagnosticsCheckInstalledSettings(t *testing.T) {
	r := managedRuntime(t, filepath.Join(t.TempDir(), "root"))
	r.Environ["GATEWORK_ENVIRONMENT"] = "lab"
	commandJSON(t, r, 0, "settings", "init")
	file := r.env().ConfigPath()
	if err := os.WriteFile(file, []byte("parallel: -1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r.Environ["NETOPS_PARALLEL"] = "3"
	for _, args := range [][]string{{"settings", "doctor"}, {"settings", "validate", "--all-environments"}} {
		if result := commandJSON(t, r, 2, args...); !strings.Contains(result, `"field":"netops"`) {
			t.Fatal(result)
		}
	}
	commandJSON(t, r, 2, "settings", "show")
	if err := os.WriteFile(file, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	commandJSON(t, r, 2, "settings", "show")
	delete(r.Environ, "NETOPS_PARALLEL")
	commandJSON(t, r, 0, "settings", "show")
}

func TestLayoutMigrationReadOnly(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, ".gatework")
	if err := os.MkdirAll(filepath.Join(root, "environments"), 0700); err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{
		"netops.yml":           "environment: lab\nenvironments: {lab: {inventory: old.yml}}\ndirectory: /secret-path\n",
		"wireless.yml":         "environment: lab\njournal: /never-output\n",
		"environments/lab.yml": "inventory: old.yml\n",
		".env":                 "PASSWORD=never-output",
	} {
		if err := os.WriteFile(filepath.Join(root, path), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r := managedRuntime(t, root)
	commandJSON(t, r, 2, "settings", "init")
	commandJSON(t, r, 2, "settings", "migrate", "--from-config", root)
	out := commandJSON(t, r, 0, "settings", "migrate", "--from-config", root, "--dry-run")
	if strings.Contains(out, "never-output") || strings.Contains(out, "secret-path") || !strings.Contains(out, "destination_conflict") || !strings.Contains(out, "remove:journal") {
		t.Fatal("bad projection", out)
	}
	if _, err := os.Stat(filepath.Join(root, "gatework.yml")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("old root changed")
	}
}

func TestLayoutImportAndOverrides(t *testing.T) {
	root := filepath.Join(t.TempDir(), "managed")
	r := managedRuntime(t, root)
	commandJSON(t, r, 0, "settings", "init")
	src := filepath.Join(t.TempDir(), "source.yml")
	if err := os.WriteFile(src, []byte("parallel: 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	commandJSON(t, r, 2, "settings", "import", src, "--replace")
	if err := os.WriteFile(src, []byte("parallel: 7\n"), 0600); err != nil {
		t.Fatal(err)
	}
	commandJSON(t, r, 0, "settings", "import", src, "--replace")
	if err := os.WriteFile(src, []byte("tftp: {vrf: test_vrf}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	commandJSON(t, r, 0, "settings", "import", src, "--replace")
	if err := os.Remove(src); err != nil {
		t.Fatal(err)
	}
	out := commandJSON(t, r, 0, "settings", "show")
	if !strings.Contains(out, "test_vrf") {
		t.Fatal(out)
	}
	if err := os.WriteFile(r.env().ConfigPath(), []byte("directory: /tmp/legacy\n"), 0600); err != nil {
		t.Fatal(err)
	}
	commandJSON(t, r, 2, "settings", "show")
}

func TestTransferManifest(t *testing.T) {
	r := managedRuntime(t, filepath.Join(t.TempDir(), "managed"))
	commandJSON(t, r, 0, "settings", "init")
	report := commandJSON(t, r, 0, "settings", "paths", "--transfer")
	for _, key := range []string{"secrets", "leases", "logs", "recordings", "security", "cache", "run"} {
		if strings.Contains(report, `"purpose":"`+key+`"`) {
			t.Errorf("unexpected transfer entry: %s", key)
		}
	}
	if !strings.Contains(report, "/artifacts") || !strings.Contains(report, "data/changes/wireless") || !strings.Contains(report, "data/changes/fabric") || !strings.Contains(report, "gatework.yml") {
		t.Fatal("missing portable entries")
	}
}

func TestLayoutChecksEveryModuleWithoutOpeningProviders(t *testing.T) {
	r := managedRuntime(t, filepath.Join(t.TempDir(), "root"))
	r.Environ["GATEWORK_ENVIRONMENT"] = "lab"
	commandJSON(t, r, 0, "settings", "init")
	dir := r.env().Paths("lab").Config()
	for _, spec := range modules() {
		name := spec.Name
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name+".yml")
			if err := os.WriteFile(path, []byte("environment: wrong\n"), 0600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.Remove(path); err != nil {
					t.Error(err)
				}
			})
			for _, args := range [][]string{{"settings", "doctor"}, {"settings", "validate", "--all-environments"}} {
				out := commandJSON(t, r, 2, args...)
				if !strings.Contains(out, `"field":"`+name+`"`) || strings.Contains(out, "wrong") {
					t.Fatal(out)
				}
			}
		})
	}
	commandJSON(t, r, 0, "settings", "doctor")
	r.Environ["GATEWORK_ENVIRONMENT"] = "unknown"
	commandJSON(t, r, 2, "settings", "paths")
	r.Environ["GATEWORK_ENVIRONMENT"] = "lab"
	commandJSON(t, r, 2, "settings", "paths", "--module", "bam", "--purpose", "cache")
}

func TestLayoutMigrationReportsLinksWithoutReadingThem(t *testing.T) {
	root := t.TempDir()
	r := managedRuntime(t, root)
	if err := os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "missing-private"), filepath.Join(root, "wireless.yml")); err != nil {
		t.Fatal(err)
	}
	if out := commandJSON(t, r, 2, "settings", "init"); !strings.Contains(out, "migration_required") {
		t.Fatal(out)
	}
	out := commandJSON(t, r, 0, "settings", "migrate", "--from-config", root, "--dry-run")
	if !strings.Contains(out, "symlink_not_followed") || strings.Contains(out, "missing-private") {
		t.Fatal(out)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 1 {
		t.Fatal(entries, err)
	}
}
