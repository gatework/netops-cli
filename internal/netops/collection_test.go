package netops

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/snapshot"
)

func TestBackupAndExecCollectionLocation(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"fresh", "legacy", "override"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			const config = "hostname sw1\n"
			r, _, diag := testRuntime(t, &fakeDialer{s: &fakeSession{text: config}})
			base := r.env().DataDir()
			oldConfigs, oldRuntime := filepath.Join(base, "archive"), filepath.Join(base, "snapshots")
			if mode != "fresh" {
				for _, dir := range []string{oldConfigs, oldRuntime} {
					if err := os.MkdirAll(dir, 0o700); err != nil {
						t.Fatal(err)
					}
				}
			}
			want := filepath.Join(base, "latest")
			if mode == "override" {
				shared := t.TempDir()
				r.Environ["GATEWORK_COLLECTIONS_DIR"] = shared
				want = filepath.Join(shared, "netops", "latest")
			}
			for _, args := range [][]string{{"collect", "--quiet"}, {"collect", "--command", "show version", "--quiet"}} {
				if code := r.Run(t.Context(), args); code != 0 {
					t.Fatalf("%v: exit %d: %s", args, code, diag.String())
				}
			}
			ar, err := archive.Open(filepath.Join(want, "configs"))
			if err != nil {
				t.Fatal(err)
			}
			v, err := ar.Latest(t.Context(), testDevice("1").ID)
			if err != nil {
				t.Fatal(err)
			}
			body, err := ar.Get(t.Context(), v)
			if err != nil || body != config {
				t.Fatal("stored configuration differs", err)
			}
			snap, err := snapshot.Open(filepath.Join(want, "runtime"))
			if err != nil {
				t.Fatal(err)
			}
			c, ok, err := snap.Load(t.Context(), testDevice("1").Mgmt)
			if err != nil || !ok || len(c.Outputs) != 1 || c.Outputs[0].Command != "show version" {
				t.Fatal("stored snapshot differs", err)
			}
			for old, name := range map[string]string{oldConfigs: "configs", oldRuntime: "runtime"} {
				if mode == "override" {
					files, err := os.ReadDir(old)
					if err != nil || len(files) != 0 {
						t.Fatalf("custom root changed old directory %s", old)
					}
				} else {
					a, err := os.Stat(old)
					if err != nil {
						t.Fatal(err)
					}
					b, err := os.Stat(filepath.Join(want, name))
					if err != nil || !os.SameFile(a, b) {
						t.Fatalf("old store %s and current store differ", name)
					}
				}
			}
			runs, err := os.ReadDir(filepath.Join(base, "runs"))
			if err != nil || len(runs) != 2 {
				t.Fatal("missing audit batches", err)
			}
		})
	}
}

func TestCollectEntry(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, directory, phase string
		args                   []string
	}{
		{"configuration", "configs", "备份配置", []string{"collect", "--parallel", "2"}},
		{"runtime", "runtime", "采集设备回显", []string{"collect", "--parallel", "2", "--command", "show version"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, out, diag := testRuntime(t, &fakeDialer{s: &fakeSession{text: "hostname sw1\n"}})
			if code := r.Run(t.Context(), tc.args); code != 0 {
				t.Fatalf("exit %d: %s", code, diag)
			}
			latest := filepath.Join(r.env().CollectionDir(), "latest")
			if out.String() != latest+"\n" || !strings.Contains(diag.String(), tc.phase+" 1/1") {
				t.Fatalf("stdout %q, stderr %q", out, diag)
			}
			if files, err := os.ReadDir(filepath.Join(latest, tc.directory)); err != nil || len(files) == 0 {
				t.Fatalf("missing collected data: %v", err)
			}
		})
	}
}

func TestCollectValidatesCommandsBeforeOpeningDevice(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{s: &fakeSession{}}
	r, out, _ := testRuntime(t, d)
	if code := r.Run(t.Context(), []string{"--quiet", "collect", "--command", "invalid-query"}); code == 0 || d.opened != 0 {
		t.Fatalf("exit %d, opened %d", code, d.opened)
	}
	if strings.Contains(out.String(), "sw1") {
		t.Fatalf("unexpected device list: %q", out)
	}
}

func TestIndependentOldAndCurrentStoresArePreserved(t *testing.T) {
	t.Parallel()
	e := bootstrap.Env{App: "netops", Home: t.TempDir()}
	dirs := []string{filepath.Join(e.DataDir(), "archive"), filepath.Join(e.DataDir(), "latest", "configs")}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "existing"), []byte(dir), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := collectionPath(e, "configs", "archive"); !errors.Is(err, errCollectionConflict) {
		t.Fatalf("expected conflicting stores, got %v", err)
	}
	for _, dir := range dirs {
		data, err := os.ReadFile(filepath.Join(dir, "existing"))
		if err != nil || string(data) != dir {
			t.Fatal("existing data changed", err)
		}
	}
}
