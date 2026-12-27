package suite_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops-cli/suite"
	"github.com/gatework/netops/v2/operator"
)

func TestEndpointEnvironment(t *testing.T) {
	config, data := t.TempDir(), t.TempDir()
	t.Setenv("HOME", "")
	t.Setenv("GATEWORK_CONFIG_HOME", "")
	t.Setenv("GATEWORK_DATA_HOME", data)
	t.Setenv("GATEWORK_ENVIRONMENT", "other")
	registry := func(name string) *operator.Registry {
		t.Helper()
		r, err := operator.NewRegistry(suite.ForEnvironment(name, t.TempDir()))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	standalone := registry("")
	call := func(r *operator.Registry, id string, args map[string]any) map[string]any {
		t.Helper()
		doc, err := r.Call(t.Context(), "netops."+id, args, nil)
		if err != nil {
			t.Fatal(id, err)
		}
		return doc
	}
	for _, id := range []string{"check", "locate"} {
		var args map[string]any
		if id == "locate" {
			args = map[string]any{"target": "192.0.2.71"}
		}
		doc := call(standalone, id, args)
		body, err := json.Marshal(doc["issues"])
		if err != nil || doc["status"] != "partial" || !bytes.Contains(body, []byte("environment_missing")) {
			t.Fatalf("%s: %s, %v", id, body, err)
		}
	}
	entries, err := os.ReadDir(data)
	if err != nil || len(entries) != 0 {
		t.Fatalf("offline queries created data: %v, %v", entries, err)
	}
	if doc := call(standalone, "settings.show", nil); doc["status"] != "ok" {
		t.Fatalf("data-only service account: %v", doc)
	}
	// A service started without a profile stays in its default namespace if
	// the CLI configuration later selects a different network.
	settings := "environment: other\nenvironments:\n  lab:\n    inventory: lab.yml\n  other:\n    inventory: other-private-inventory.yml\n"
	t.Setenv("GATEWORK_CONFIG_HOME", config)
	if err := os.WriteFile(filepath.Join(config, "netops.yml"), []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	lab := registry("lab")
	for _, tc := range []struct {
		reg  *operator.Registry
		name string
	}{{standalone, "default"}, {lab, "lab"}} {
		for _, id := range []string{"settings.show", "settings.defaults"} {
			doc := call(tc.reg, id, nil)
			body, err := json.Marshal(doc["result"])
			if err != nil || doc["status"] != "ok" || !bytes.Contains(body, []byte(`"environment":"`+tc.name+`"`)) || bytes.Contains(body, []byte("other-private-inventory")) {
				t.Fatalf("%s/%s: %s, %v", tc.name, id, body, err)
			}
		}
	}
	if _, err := lab.Call(t.Context(), "netops.describe", map[string]any{"environment": "other"}, nil); !errors.Is(err, operator.ErrArguments) {
		t.Fatalf("describe accepted a foreign environment: %v", err)
	}
	ref := strings.Repeat("a", 64)
	for _, tc := range []struct {
		id   string
		args map[string]any
		cli  []string
	}{
		{"change.apply", map[string]any{"reference": ref}, []string{"netops", "change", "--apply", ref, "--confirm", ref, "--environment", "lab"}},
		{"change.apply", nil, []string{"netops", "change", "--apply", "PLAN_ID", "--confirm", "PLAN_ID", "--environment", "lab"}},
		{"cache.import", map[string]any{"directory": "inputs"}, []string{"netops", "cache", "import", "--environment", "lab", "--", "inputs"}},
		{"export", map[string]any{"output": "archive.json"}, []string{"netops", "export", "--environment", "lab", "--output=archive.json"}},
	} {
		doc := call(lab, tc.id, tc.args)
		result, _ := doc["result"].(map[string]any)
		argv, _ := result["cli"].([]string)
		if doc["status"] != "requires_operator" || !slices.Equal(argv, tc.cli) {
			t.Errorf("%s: got %v, want %v", tc.id, argv, tc.cli)
		}
	}
}
