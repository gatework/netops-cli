package suite

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/netops/v2/admission"
	"github.com/gatework/netops/v2/operator"
)

func TestScopedRuntimeDiagnostics(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWORK_HOME", root)
	t.Setenv("GATEWORK_MODULE", "netops")
	t.Setenv("GATEWORK_ENVIRONMENT", "lab")
	env := filepath.Join(root, "environments", "lab")
	cfg := filepath.Join(env, "config")
	if err := os.MkdirAll(cfg, 0700); err != nil {
		t.Fatal(err)
	}
	for file, body := range map[string]string{
		filepath.Join(root, "gatework.yml"):   "layout_version: 4\ncollect: {parallel: 50}\n",
		filepath.Join(cfg, "environment.yml"): "inventory: private-sentinel.yml\ncollect: {max_parallel: 50, modules: {wireless: {parallel: 10}}}\n",
	} {
		if err := os.WriteFile(file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := operator.WithParallelLimit(t.Context(), 8)
	for _, mod := range []string{"wireless", "swtele"} {
		_, done, err := admission.Begin(ctx, admission.Config{Dir: filepath.Join(env, "run", "admission"), Module: mod, Publication: "private-sentinel-" + mod, MaxParallel: 50, ModuleParallel: 10, Parallel: 8})
		if err != nil {
			t.Fatal(err)
		}
		defer done()
	}
	for _, action := range []string{"jobs.status", "settings.explain"} {
		op := boundOperation(diagnosticOperation(action), "lab")
		registry, err := operator.NewRegistry([]operator.Operation{op})
		if err != nil {
			t.Fatal(err)
		}
		if err := registry.ValidateArguments(op.ID, input{"environment": "other", "module": "wireless"}); err == nil {
			t.Fatal("accepted another environment")
		}
		if err := registry.ValidateArguments(op.ID, input{"module": "unexpected"}); err == nil {
			t.Fatal("accepted non-collector")
		}
		doc, err := registry.Call(ctx, op.ID, input{"module": "wireless"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(doc)
		if err != nil || bytes.Contains(b, []byte("private-sentinel")) || bytes.Contains(b, []byte(root)) || bytes.Contains(b, []byte("job_id")) {
			t.Fatal("unexpected diagnostic disclosure")
		}
		if action == "jobs.status" && !bytes.Contains(b, []byte(`"running":1`)) {
			t.Fatal(string(b))
		}
		if action == "settings.explain" && (!bytes.Contains(b, []byte(`"effective":8`)) || !bytes.Contains(b, []byte(`"requested":10`))) {
			t.Fatal(string(b))
		}
	}
}
