package gatewayconfig_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/netops-cli/gatewayconfig"
	"github.com/gatework/netops/v2/bootstrap"
)

func TestOfflineManifest(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	spec := gatewayconfig.LayoutSpec()
	env := bootstrap.Env{App: spec.Name, Environ: map[string]string{"GATEWORK_HOME": root, "GATEWORK_ENVIRONMENT": "lab"}}
	doc := bootstrap.SettingsFile{Path: env.ConfigPath()}
	for _, fields := range []string{
		"policy: net-mcp/policy.yml",
		"netdisco: ../secrets/providers/nd.yml\nbindings: net-mcp/bindings.yml",
		"profiles: {dev: 'http://127.0.0.1:8080'}",
	} {
		doc.Body = []byte("version: 1\n" + fields)
		if err := spec.Validate(env, doc); err != nil {
			t.Fatalf("unexpected provider access: %v", err)
		}
	}
	for _, fields := range []string{
		"version: 2\npolicy: policy.yml", "version: 1\nunknown: true", "version: 1",
		"version: 1\nzabbix: public.yml", "version: 1\npolicy: ../secrets/policy.yml",
		"version: 1\nnetdisco: ../../other/secrets/nd.yml",
		"version: 1\nprofiles: {a: 'https://example.test?token=placeholder'}",
	} {
		doc.Body = []byte(fields)
		if err := spec.Validate(env, doc); err == nil {
			t.Errorf("unexpectedly accepted %q", fields)
		}
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) > 0 {
		t.Fatal("validation created local state", err)
	}
	doc.Path = filepath.Join(t.TempDir(), "external.yml")
	doc.Body = []byte("version: 1\npolicy: policy.yml")
	if err := spec.Validate(env, doc); err == nil {
		t.Fatal("accepted a foreign manifest")
	}
}
