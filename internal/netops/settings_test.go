package netops

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSettingsPathOrigins(t *testing.T) {
	home := t.TempDir()
	t.Chdir(home)
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	site := filepath.Join(cwd, "config")
	if err := os.Mkdir(site, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(site, "site.yml")
	if err := os.WriteFile(path, []byte("inventory: devices.yml\nssh: {known_hosts: server.known}\ntftp: {verification_root: archive}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r, _, _ := testRuntime(t, nil)
	r.Environ = map[string]string{"GATEWORK_DATA_HOME": "local-state", "GATEWORK_LEASES_DIR": "locks", "NETOPS_INVENTORY": "devices.yml", "NETOPS_KNOWN_HOSTS": "keys"}
	s, _, err := r.load(t.Context(), options{config: path})
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(cwd, "local-state", "v2")
	if r.env().DataRoot() != root || r.env().SharedDir("leases") != filepath.Join(cwd, "locks", "v2") || s.Directory != filepath.Join(root, "environments/default/tools/netops/runs") || s.Inventory != filepath.Join(cwd, "devices.yml") || s.SSH.KnownHosts != filepath.Join(cwd, "keys") {
		t.Fatalf("root=%q dir=%q inventory=%q known_hosts=%q", r.env().DataRoot(), s.Directory, s.Inventory, s.SSH.KnownHosts)
	}
	delete(r.Environ, "NETOPS_INVENTORY")
	delete(r.Environ, "NETOPS_KNOWN_HOSTS")
	r.Environ["NETOPS_DIRECTORY"] = "output"
	s, _, err = r.load(t.Context(), options{config: path})
	if err != nil || s.TFTP.Root != filepath.Join(site, "archive") || s.Inventory != filepath.Join(site, "devices.yml") || s.SSH.KnownHosts != filepath.Join(site, "server.known") || s.Directory != filepath.Join(cwd, "output", "v2") {
		t.Fatalf("YAML/override: %v %q %q %q %q", err, s.Inventory, s.SSH.KnownHosts, s.Directory, s.TFTP.Root)
	}
	r.Environ["NETOPS_TFTP_ROOT"] = "archive"
	for flag, want := range map[string]string{"": filepath.Join(cwd, "archive"), "flag": filepath.Join(cwd, "flag"), "ssh://u@host.example/srv": "ssh://u@host.example/srv"} {
		s, _, err := r.load(t.Context(), options{config: path, root: flag})
		if err != nil || s.TFTP.Root != want {
			t.Errorf("flag=%q root=%q want=%q err=%v", flag, s.TFTP.Root, want, err)
		}
	}
}

func TestSettingsValidationIdentifiesSelectedAndCandidateProfiles(t *testing.T) {
	t.Parallel()
	r, out, diag := testRuntime(t, nil)
	r.Source = nil
	dir := t.TempDir()
	cfg := r.env().ConfigPath()
	if err := os.MkdirAll(filepath.Dir(cfg), 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("devices.yml", "devices: [{id: a, mgmt: 192.0.2.1, platform: cisco_ios}]\n")
	write("site.env", "invalid\x00ignored-secret")
	good := "environment: lab\nenvironments:\n  lab: {inventory: devices.yml}\n"
	shared := write("site.yml", good+"  unused: {inventory: devices.yml, config_ttl: -1s}\n")
	if err := os.Symlink(shared, cfg); err != nil {
		t.Fatal(err)
	}
	candidate := write("candidate.yml", strings.ReplaceAll(good, "devices.yml", "missing.yml"))
	complete := write("complete.yml", good)
	check := func(want int, args ...string) map[string]any {
		t.Helper()
		out.Reset()
		diag.Reset()
		code := r.Run(t.Context(), append([]string{"settings", "validate", "--json"}, args...))
		var doc struct{ Result map[string]any }
		if code != want || json.Unmarshal(out.Bytes(), &doc) != nil || strings.Contains(out.String()+diag.String(), "ignored-secret") {
			t.Fatalf("%v exit=%d %s %s", args, code, out, diag)
		}
		return doc.Result
	}
	shared, err := filepath.EvalSymlinks(shared)
	if err != nil {
		t.Fatal(err)
	}
	selected := check(0)
	if selected["scope"] != "selected" || selected["environment_path"] != shared || selected["environment"] != "lab" {
		t.Fatal(selected)
	}
	check(2, "--all-environments")
	alt := check(0, candidate)
	if alt["ignored_declarations"] != true || alt["environment_path"] != shared {
		t.Fatal(alt)
	}
	check(2, candidate, "--all-environments")
	out.Reset()
	if code := r.Run(t.Context(), []string{"settings", "import", candidate, "--replace", "--dry-run", "--json"}); code == 0 {
		t.Fatal("import validated against another file")
	}
	if target, err := filepath.EvalSymlinks(cfg); err != nil || target != shared {
		t.Fatal("failed import changed configuration")
	}
	if err := os.Remove(cfg); err != nil {
		t.Fatal(err)
	}
	if got := check(0, complete, "--all-environments"); got["scope"] != "declared" {
		t.Fatal(got)
	}
	if _, err := os.Stat(r.env().DataRoot()); !os.IsNotExist(err) {
		t.Fatal("validation created runtime data")
	}
	r.operatorEnvironment = new("lab")
	check(2, complete, "--all-environments")
}
