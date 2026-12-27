package netops

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/inventory"
)

func TestDeployChecksProcedureBeforeFirstWrite(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{s: &fakeSession{text: "hostname sw1\n", saveDrift: true}}
	r, out, diag := testRuntime(t, d)
	snap := scriptSnapshot(t, &r, out, d.s.text, testDevice("1"))
	file := filepath.Join(r.Home, "script.txt")
	if err := os.WriteFile(file, []byte("action"), 0600); err != nil {
		t.Fatal(err)
	}
	ref := issueTestPlan(t, r, out, "deploy", "--snapshot", snap, "--script", file, "--save")
	if code := r.Run(t.Context(), []string{"change", "--apply", ref, "--confirm", ref, "--json", "--quiet"}); code != 1 || len(d.s.calls) != 1 || d.s.calls[0] != "config" {
		t.Fatalf("exit=%d calls=%v %s %s", code, d.s.calls, diag, out)
	}
}

type staleSource struct{}

func (staleSource) Name() string { return "previous" }
func (staleSource) Devices(context.Context) ([]device.Device, inventory.Report, error) {
	return []device.Device{testDevice("1")}, inventory.Report{CacheStatus: inventory.CacheStale, Stale: true, Rows: 1, FetchedAt: time.Unix(1, 0)}, nil
}

func TestStaleInventoryIsDisplayOnly(t *testing.T) {
	d := &fakeDialer{s: &fakeSession{text: "hostname sw1\n"}}
	r, out, _ := testRuntime(t, d)
	snap := scriptSnapshot(t, &r, out, d.s.text, testDevice("1"))
	ref := issueTestPlan(t, r, out, "save", "--snapshot", snap)
	r.Source = staleSource{}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"collect", []string{"collect"}},
		{"max_age", []string{"collect", "--max-age", "1h"}},
		{"live", []string{"inventory", "list", "--live"}},
		{"topology", []string{"topology", "discover", "--collect"}},
		{"save", []string{"change", "--apply", ref, "--confirm", ref}},
		{"remote", []string{"backup", "remote", "--server", "192.0.2.2", "--remote-username", "lab"}},
		{"transfer", []string{"backup", "tftp", "--server", "192.0.2.2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out.Reset()
			code := r.Run(t.Context(), append(tc.args, "--json", "--quiet"))
			if code == 0 || d.opened != 0 || len(d.s.calls) != 0 {
				t.Fatalf("stale targets used: %d %v", code, d.s.calls)
			}
		})
	}
	if _, err := os.Stat(filepath.Join(r.env().ToolDir("operator-network"), "changes", "attempts")); !os.IsNotExist(err) {
		t.Fatal("unexpected send intent", err)
	}
	out.Reset()
	code := r.Run(t.Context(), []string{"inventory", "list", "--offline", "--json"})
	var doc struct{ Result runResult }
	if code != 0 || json.Unmarshal(out.Bytes(), &doc) != nil || len(doc.Result.Inventory) != 1 || !doc.Result.Inventory[0].FetchedAt.Equal(time.Unix(1, 0)) || doc.Result.Inventory[0].Status != inventory.CacheStale || d.opened != 0 {
		t.Fatalf("missing provenance: %d %s", code, out)
	}
}

func TestRefusedSourceBlocksCollection(t *testing.T) {
	var reject atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reject.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Query().Get("offset") == "0" {
			fmt.Fprint(w, `[{"ip":"192.0.2.1","name":"sw1","vendor":"Cisco","os":"ios","model":"ISR4451"}]`)
			return
		}
		fmt.Fprint(w, "[]")
	}))
	defer server.Close()
	d := &fakeDialer{s: &fakeSession{text: "hostname sw1\n"}}
	r, out, _ := testRuntime(t, d)
	r.Source = nil
	r.Environ["ND_API_KEY"] = "fixture"
	path := filepath.Join(r.Home, "settings.yml")
	if err := os.WriteFile(path, fmt.Appendf(nil, "netdisco:\n  url: %s\n  allow_insecure_http: true\n  cache_namespace: lab\n  fallback_max_age: 1h\n  cache_ttl: 1ns\n", server.URL), 0600); err != nil {
		t.Fatal(err)
	}
	for i, arg := range [][]string{{"inventory", "list", "--live"}, {"collect"}, {"inventory", "list", "--live"}} {
		reject.Store(i != 0)
		out.Reset()
		before := d.opened
		code := r.Run(t.Context(), append(arg, "--settings", path, "--json", "--quiet"))
		var doc struct {
			Status string
			Result struct{ Inventory []inventoryStatus }
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if (i == 0) != (code == 0) || d.opened != before {
			t.Fatalf("step %d code=%d opened=%d", i, code, d.opened)
		}
		t.Logf("step=%d rejected=%v args=%v exit=%d status=%s sessions=%d inventory=%v", i, reject.Load(), arg, code, doc.Status, d.opened-before, doc.Result.Inventory)
	}
}

func TestPlansBindSaveBeforeOpeningDevice(t *testing.T) {
	d := &fakeDialer{s: &fakeSession{text: "hostname applied\n"}}
	r, out, _ := testRuntime(t, d)
	snap := scriptSnapshot(t, &r, out, d.s.text, testDevice("1"))
	file := filepath.Join(r.Home, "deploy.txt")
	if err := os.WriteFile(file, []byte("fixture action"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"save", "deploy"} {
		args := []string{"--snapshot", snap}
		if kind == "deploy" {
			args = append(args, "--script", file, "--save")
		}
		ref := issueTestPlan(t, r, out, kind, args...)
		if rc := r.Run(t.Context(), []string{"change", "--show", ref, "--json"}); rc != 0 {
			t.Fatal(rc)
		}
		var doc struct{ Result review }
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if !doc.Result.Save || doc.Result.SavePolicy != savePolicyVersion || len(doc.Result.SaveProcedures) != 1 || len(doc.Result.Baselines) != 1 || d.opened != 0 {
			t.Fatalf("%s approval incomplete: %+v", kind, doc.Result)
		}
		t.Logf("kind=%s save=%v procedures=%d baselines=%d sessions=%d", kind, doc.Result.Save, len(doc.Result.SaveProcedures), len(doc.Result.Baselines), d.opened)
	}
}
