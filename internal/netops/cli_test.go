package netops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/bootstrap"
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
		{"explicit", []string{"--settings", path, "settings", "show", "--format", "json"}, filepath.Join(home, "chosen", "v2")},
		{"discovery disabled", []string{"settings", "show", "--no-settings", "--json"}, filepath.Join((bootstrap.Env{Home: home, App: "netops"}).ToolDir("default"), "runs")},
		{"global JSON", []string{"--json", "settings", "show", "--no-settings"}, filepath.Join((bootstrap.Env{Home: home, App: "netops"}).ToolDir("default"), "runs")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out, diag bytes.Buffer
			inventory := filepath.Join(home, "standalone.yml")
			r := Runtime{Home: home, Environ: map[string]string{"NETOPS_CONFIG": filepath.Join(home, "missing"), "NETOPS_INVENTORY": inventory}, Out: &out, Err: &diag}
			if exit := r.Run(t.Context(), tc.args); exit != 0 {
				t.Fatalf("exit %d: %s", exit, diag.String())
			}
			var doc struct {
				Schema, Operation string
				Result            struct {
					Settings        settings
					InventorySource string `json:"inventory_source"`
					Inventory       string
				}
			}
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Schema != "gatework.operation.v2" || doc.Operation != "netops.settings.show" || doc.Result.Settings.Directory != tc.want {
				t.Fatalf("directory %q, schema %q, error %v", doc.Result.Settings.Directory, doc.Schema, err)
			}
			if doc.Result.Inventory != inventory || doc.Result.Settings.Inventory != inventory || doc.Result.InventorySource != "NETOPS_INVENTORY" {
				t.Fatalf("incorrect standalone inventory provenance: %+v", doc.Result)
			}
		})
	}
}

func TestLocalCommandsDoNotLoadConfiguration(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"--version"}, {"completion", "bash"}, {"settings", "defaults"}} {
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
	if code := r.Run(context.Background(), []string{"settings", "init"}); code != 0 {
		t.Fatal(out.String())
	}
	path := filepath.Join(home, ".gatework", "netops.yml")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if code := r.Run(context.Background(), []string{"settings", "init"}); code != 0 {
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
	if code := r.Run(context.Background(), []string{"--settings", path, "settings", "validate"}); code != 2 {
		t.Fatalf("code=%d", code)
	}
	if strings.Contains(diagnostic.String(), "do-not-print-me") {
		t.Fatal("configuration secret leaked")
	}
}

func TestMissingInventoryHasActionableDiagnostic(t *testing.T) {
	for _, args := range [][]string{{"collect"}, {"settings", "validate"}} {
		var out, diag bytes.Buffer
		r := Runtime{Home: t.TempDir(), Environ: map[string]string{}, Out: &out, Err: &diag}
		if code := r.Run(t.Context(), args); code != 2 || !strings.Contains(diag.String(), "netdisco.url") || strings.Contains(diag.String(), "逐设备报告") {
			t.Fatalf("%v: code=%d stdout=%q stderr=%q", args, code, &out, &diag)
		}
	}
}

func TestNetdiscoConfigCheckAcceptsHTTPDefaults(t *testing.T) {
	var out, diag bytes.Buffer
	r := Runtime{Home: t.TempDir(), Environ: map[string]string{"ND_URL": "https://example.invalid", "ND_CACHE_MODE": "only", "ND_CACHE_NAMESPACE": "test-only"}, Out: &out, Err: &diag}
	if code := r.Run(t.Context(), []string{"settings", "validate"}); code != 0 {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, &out, &diag)
	}
}

func TestStaticInventoryCommandsIgnoreUnusedCredentials(t *testing.T) {
	home := t.TempDir()
	cfg := filepath.Join(home, "site.yml")
	if err := os.WriteFile(cfg, []byte("inventory: devices.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "devices.yml"), []byte("devices: [{id: edge, mgmt: 192.0.2.11, platform: cisco_ios}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "site.env"), []byte("invalid\x00test-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"inventory", "list"}, 0},
		{[]string{"cache", "status"}, 1}, // No stored observations.
		{[]string{"settings", "show"}, 0},
		{[]string{"settings", "validate"}, 0},
		{[]string{"backup", "plan"}, 0},
		{[]string{"collect"}, 2},
	} {
		var out, diag bytes.Buffer
		r := Runtime{Home: home, Environ: map[string]string{"NETOPS_CONFIG": cfg}, Out: &out, Err: &diag}
		if code := r.Run(t.Context(), tc.args); code != tc.code || strings.Contains(out.String()+diag.String(), "test-secret") {
			t.Fatalf("%v: exit %d, expected %d; diagnostic %s", tc.args, code, tc.code, diag.String())
		}
	}
}

func TestInventoryCheckAndReadAgree(t *testing.T) {
	home := t.TempDir()
	cfg := filepath.Join(home, "netops.yml")
	body := "devices: [{id: a, mgmt: 192.0.2.1}, {id: b, mgmt: 192.0.2.1}]"
	if err := os.WriteFile(filepath.Join(home, "devices.yml"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	for _, config := range []string{"inventory: devices.yml\n", "netdisco: {url: https://example.invalid, name_match: glob, exclude_names: ['[']}\n"} {
		if err := os.WriteFile(cfg, []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"settings", "validate"}, {"inventory", "list"}} {
			var out, diag bytes.Buffer
			r := Runtime{Home: home, Environ: map[string]string{"NETOPS_CONFIG": cfg}, Out: &out, Err: &diag}
			if code := r.Run(t.Context(), args); code != 2 || out.Len() > 0 {
				t.Errorf("%v: exit %d, stdout %s", args, code, out.String())
			}
		}
	}
}

func TestParallelOverrideUsesHighestPrecedence(t *testing.T) {
	r, _, _ := testRuntime(t, &fakeDialer{})
	cfg := filepath.Join(r.Home, "netops.yml")
	if err := os.WriteFile(cfg, []byte("parallel: 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r.Environ["NETOPS_CONFIG"] = cfg
	r.Environ["NETOPS_PARALLEL"] = "invalid"
	if s, _, err := r.load(t.Context(), options{parallel: 2}); err != nil || s.Parallel != 2 {
		t.Fatalf("flag parallel %d, error %v", s.Parallel, err)
	}
	r.Environ["NETOPS_PARALLEL"] = "3"
	if s, _, err := r.load(t.Context(), options{}); err != nil || s.Parallel != 3 {
		t.Fatalf("environment parallel %d, error %v", s.Parallel, err)
	}
	delete(r.Environ, "NETOPS_PARALLEL")
	if code := r.Run(t.Context(), []string{"settings", "validate"}); code != 2 {
		t.Fatalf("invalid source setting: exit %d", code)
	}
}

func TestRecorderUsesEffectiveCredentialsEnvironment(t *testing.T) {
	r := Runtime{Home: t.TempDir(), Environ: map[string]string{}}
	file := filepath.Join(r.Home, "recording.env")
	if err := os.WriteFile(file, []byte("EXPECT_RECORD=invalid-setting\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dial := func(deploy bool) error {
		env, err := r.loadCredentials(t.Context(), "", file)
		if err != nil {
			return err
		}
		_, err = r.dialer(defaults(r.env()), env, deploy)
		return err
	}
	if err := dial(false); !errors.Is(err, bootstrap.ErrConfig) {
		t.Fatalf("invalid recording setting in credentials file: %v", err)
	}
	if err := dial(true); err != nil {
		t.Fatalf("deployment with recording disabled: %v", err)
	}
	r.Environ["EXPECT_RECORD"] = "off"
	if err := dial(false); err != nil {
		t.Fatalf("explicit environment override: %v", err)
	}
}

func TestSettingsUseOneSnapshot(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	r := Runtime{Home: dir, Environ: map[string]string{"GATEWORK_CONFIG_HOME": dir}}
	path := filepath.Join(dir, "netops.yml")
	before := []byte("environment: lab\nenvironments:\n  lab:\n    inventory: known.yml\n    ssh: {connect_retries: 4, login_timeout: 30s}\nssh: {connect_retries: 0}\n")
	if err := os.WriteFile(path, before, 0600); err != nil {
		t.Fatal(err)
	}
	doc, err := r.env().ReadSettings(t.Context(), "", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("invalid_field: private-value"), 0600); err != nil {
		t.Fatal(err)
	}
	got, _, err := r.loadDocument(t.Context(), options{}, doc)
	if err != nil || got.SSH.Retries != 0 || got.Inventory != filepath.Join(dir, "known.yml") || got.SSH.LoginTimeout.String() != "30s" {
		t.Fatalf("profile changed: %+v, %v", got, err)
	}
	if _, _, err := r.load(t.Context(), options{}); !errors.Is(err, bootstrap.ErrConfig) || strings.Contains(err.Error(), "private-value") {
		t.Fatalf("invalid profile: %v", err)
	}
	if _, _, err := r.load(t.Context(), options{noSettings: true}); err != nil {
		t.Fatal(err)
	}
}
