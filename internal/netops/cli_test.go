package netops

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSharedSettingsAndFormat(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	path := filepath.Join(home, "site.yml")
	if err := os.WriteFile(path, []byte("directory: chosen\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"explicit", []string{"--settings", path, "config", "show", "--format", "json"}, filepath.Join(home, "chosen")},
		{"discovery disabled", []string{"config", "show", "--no-settings", "--json"}, filepath.Join(home, ".local", "share", "gatework", "netops", "runs")},
		{"global JSON", []string{"--json", "config", "show", "--no-settings"}, filepath.Join(home, ".local", "share", "gatework", "netops", "runs")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out, diag bytes.Buffer
			r := Runtime{Home: home, Environ: map[string]string{"NETOPS_CONFIG": filepath.Join(home, "missing")}, Out: &out, Err: &diag}
			if exit := r.Run(t.Context(), tc.args); exit != 0 {
				t.Fatalf("exit %d: %s", exit, diag.String())
			}
			var doc struct {
				Schema string
				Result struct{ Settings settings }
			}
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Schema != "netops.config.show.v1" || doc.Result.Settings.Directory != tc.want {
				t.Fatalf("directory %q, schema %q, error %v", doc.Result.Settings.Directory, doc.Schema, err)
			}
		})
	}
}

func TestLocalCommandsDoNotLoadConfiguration(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"version"}, {"completion", "bash"}, {"config", "defaults"}} {
		var out, diagnostic bytes.Buffer
		r := Runtime{Home: t.TempDir(), Environ: map[string]string{"NETOPS_CONFIG": "/missing/config"}, Out: &out, Err: &diagnostic}
		if code := r.Run(context.Background(), args); code != 0 || out.Len() == 0 {
			t.Fatalf("%v: code=%d stdout=%s stderr=%s", args, code, out.String(), diagnostic.String())
		}
	}
}

func TestConfigInitDoesNotOverwrite(t *testing.T) {
	home := t.TempDir()
	var out bytes.Buffer
	r := Runtime{Home: home, Environ: map[string]string{}, Out: &out, Err: &out}
	if code := r.Run(context.Background(), []string{"config", "init"}); code != 0 {
		t.Fatal(out.String())
	}
	path := filepath.Join(home, ".gatework", "netops.yml")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if code := r.Run(context.Background(), []string{"config", "init"}); code != 0 {
		t.Fatal(out.String())
	}
	actual, _ := os.ReadFile(path)
	if string(original) != string(actual) {
		t.Fatal("initializer overwrote configuration")
	}
}

func TestUnknownConfigFieldHasSafeDiagnostic(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "bad.yml")
	if err := os.WriteFile(path, []byte("password: do-not-print-me\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diagnostic bytes.Buffer
	r := Runtime{Home: home, Environ: map[string]string{}, Out: &out, Err: &diagnostic}
	if code := r.Run(context.Background(), []string{"--config", path, "config", "check"}); code != 2 {
		t.Fatalf("code=%d", code)
	}
	if strings.Contains(diagnostic.String(), "do-not-print-me") {
		t.Fatal("configuration secret leaked")
	}
}

func TestMissingInventoryHasActionableDiagnostic(t *testing.T) {
	for _, args := range [][]string{{"collect"}, {"config", "check"}} {
		var out, diag bytes.Buffer
		r := Runtime{Home: t.TempDir(), Environ: map[string]string{}, Out: &out, Err: &diag}
		if code := r.Run(t.Context(), args); code != 2 || !strings.Contains(diag.String(), "netdisco.url") || strings.Contains(diag.String(), "逐设备报告") {
			t.Fatalf("%v: code=%d stdout=%q stderr=%q", args, code, &out, &diag)
		}
	}
}

func TestNetdiscoConfigCheckAcceptsHTTPDefaults(t *testing.T) {
	var out, diag bytes.Buffer
	r := Runtime{Home: t.TempDir(), Environ: map[string]string{"ND_URL": "https://example.invalid", "ND_CACHE_MODE": "only"}, Out: &out, Err: &diag}
	if code := r.Run(t.Context(), []string{"config", "check"}); code != 0 {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, &out, &diag)
	}
}
