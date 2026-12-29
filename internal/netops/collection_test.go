package netops

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/snapshot"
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
				want = filepath.Join(shared, "v2", "netops", "latest")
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
			v, err := ar.Latest(t.Context(), cache.DeviceKey(testDevice("1"), testDevice("1").Labels["view"]))
			if err != nil {
				t.Fatal(err)
			}
			body, err := ar.Get(t.Context(), v)
			if err != nil || body != config {
				t.Fatal("stored configuration differs", err)
			}
			snap, err := snapshot.OpenDevice(filepath.Join(want, "runtime"), testDevice("1"))
			if err != nil {
				t.Fatal(err)
			}
			c, ok, err := snap.Load(t.Context(), testDevice("1").Mgmt)
			if err != nil || !ok || len(c.Outputs) != 1 || c.Outputs[0].Command != "show version" {
				t.Fatal("stored snapshot differs", err)
			}
			for _, old := range []string{oldConfigs, oldRuntime} {
				files, err := os.ReadDir(old)
				if mode == "fresh" && os.IsNotExist(err) {
					continue
				}
				if mode == "fresh" || err != nil || len(files) != 0 {
					t.Fatalf("changed legacy directory %s", old)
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
	if path, err := (Runtime{Home: e.Home}).collectionPath("configs"); err != nil || path != dirs[1] {
		t.Fatalf("current store path = %s, error = %v", path, err)
	}
	for _, dir := range dirs {
		data, err := os.ReadFile(filepath.Join(dir, "existing"))
		if err != nil || string(data) != dir {
			t.Fatal("existing data changed", err)
		}
	}
}

func TestCombinedCollectionAndPreview(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{s: &fakeSession{text: "hostname sw1\n"}}
	r, out, diagnostics := testRuntime(t, d)
	r.Environ = map[string]string{"GATEWORK_HOME": filepath.Join(t.TempDir(), "new"), "GATEWORK_ENVIRONMENT": "prd"}
	commandJSON(t, r, 0, "settings", "init")
	args := []string{"collect", "--kind", "both", "--command", "show version", "--select", "192.0.2.1"}
	plan := commandJSON(t, r, 0, append(args, "--dry-run")...)
	if d.opened != 0 || !strings.Contains(plan, `"effective":1`) || !strings.Contains(plan, `"requested":50`) {
		t.Fatal(plan, d.opened)
	}
	if code := r.Run(t.Context(), append(args, "--json")); code != 0 {
		t.Fatalf("exit %d %s %s", code, diagnostics, out)
	}
	if d.opened != 2 || !strings.Contains(out.String(), `"collections":`) || !strings.Contains(out.String(), `"job_id":`) {
		t.Fatal(out.String(), d.opened)
	}
}

func TestRejectMixedReadPlanBeforeCollection(t *testing.T) {
	t.Parallel()
	ds := []device.Device{{ID: "one", Platform: "cisco_nxos"}, {ID: "two", Platform: "not-a-driver"}, {ID: "three", Platform: "not-a-driver"}}
	var out runResult
	for _, d := range ds {
		out.Targets = append(out.Targets, target{Device: d, Status: "ready"})
	}
	admitted, err := admitCommands("exec", ds, map[string][]string{"": {"show version"}}, &out)
	if err == nil || len(admitted) > 0 || out.Reason != "command_rejected" || out.Targets[0].Status != "not_started" {
		t.Fatalf("unexpected disposition: %+v %v", out, err)
	}
	for _, row := range out.Targets[1:] {
		if row.Status != "rejected" || row.Reason != "unsupported_platform" {
			t.Fatalf("missing platform rejection: %+v", row)
		}
	}
}

func TestAcquisitionAdmission(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		group, action     string
		acquire, admitted bool
	}{
		{"backup", "tftp", false, true},
		{"backup", "remote", false, true},
		{"backup", "run", false, true},
		{"backup", "plan", false, false},
		{"exec", "plan", false, false},
		{"topology", "discover", true, true},
		{"topology", "discover", false, false},
		{"inventory", "list", false, false},
	} {
		if got := (options{acquire: tc.acquire}).needsAdmission(tc.group, tc.action); got != tc.admitted {
			t.Errorf("%+v got admission=%v", tc, got)
		}
	}
}
