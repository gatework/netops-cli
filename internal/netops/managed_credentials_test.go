package netops

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManagedKnownHosts(t *testing.T) {
	for _, name := range []string{"", "lab"} {
		t.Run("environment="+name, func(t *testing.T) {
			r := managedRuntime(t, filepath.Join(t.TempDir(), "root"))
			r.Environ["GATEWORK_ENVIRONMENT"] = name
			commandJSON(t, r, 0, "settings", "init")
			m := r.env().Paths("")
			if name != "" {
				if err := os.WriteFile(filepath.Join(m.Config(), "environment.yml"), []byte("inventory: inventory.yml\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			want := filepath.Join(m.Config(), "known_hosts")
			for _, cmd := range []string{"defaults", "show"} {
				if !strings.Contains(commandJSON(t, r, 0, "settings", cmd), want) {
					t.Fatalf("%s omits default trust path", cmd)
				}
			}
			r.Environ["NETOPS_HOST_KEY_POLICY"] = "accept-new"
			s, _, err := r.load(t.Context(), options{noSettings: true})
			if err != nil || s.SSH.KnownHosts != want || s.sources["ssh.known_hosts"] != "default" {
				t.Fatalf("unexpected trust path %q, %v", s.SSH.KnownHosts, err)
			}
			r.Environ["NETOPS_HOST_KEY_POLICY"] = "replace"
			commandJSON(t, r, 2, "settings", "show")
			r.Environ["NETOPS_KNOWN_HOSTS"] = filepath.Join(m.Config(), "other")
			commandJSON(t, r, 0, "settings", "show")
			r.Environ["NETOPS_KNOWN_HOSTS"] = filepath.Join(r.Home, "outside")
			commandJSON(t, r, 2, "settings", "show")
		})
	}
}

func TestManagedNoSettingsPreservesCredentialSources(t *testing.T) {
	t.Parallel()
	root := filepath.Join(t.TempDir(), "root")
	r := managedRuntime(t, root)
	r.Environ["GATEWORK_ENVIRONMENT"] = "lab"
	commandJSON(t, r, 0, "settings", "init")
	m := r.env().Paths("lab")
	if err := os.MkdirAll(m.Secrets(), 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"devices", "env", "flag"} {
		write(filepath.Join(m.Secrets(), name+".env"), "TEST_MARKER="+name+"\n")
	}
	write(m.ConfigFile(), "unknown_field: true\n")
	for _, tc := range []struct{ profile, flag, want string }{
		{"", "", "devices"},
		{"env_file: ../secrets/env.env\n", "", "env"},
		{"env_file: ../secrets/env.env\n", filepath.Join(m.Secrets(), "flag.env"), "flag"},
	} {
		write(filepath.Join(m.Config(), "environment.yml"), starterProfile()+tc.profile)
		o := options{method: "cli", policy: "strict", noSettings: true, envFile: tc.flag}
		s, load, _, err := r.prepareCommand(t.Context(), "backup", "", &o)
		if err != nil || s.profile == nil || s.Environment != "lab" {
			t.Fatal("missing environment", err)
		}
		values, err := load()
		if err != nil || values["TEST_MARKER"] != tc.want {
			t.Fatalf("wrong credential source, expected %s: %v", tc.want, err)
		}
	}
}
