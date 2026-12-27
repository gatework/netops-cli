package netops

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/store/snapshot"
)

func saveRuntimeView(t *testing.T, r Runtime, view string) device.Device {
	t.Helper()
	d := testDevice("1")
	d.Labels = map[string]string{"view": view, "private": "do-not-export"}
	st, err := snapshot.OpenDevice(r.topologySnapshot(), d)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	c := capture.Capture{Host: d.Mgmt, Prompt: view + "-alias#", Outputs: []capture.Output{{
		Command: "show cdp neighbors detail", Raw: "Device ID: " + view + "-peer\nInterface: Gi1/0/1, Port ID (outgoing port): Gi1/0/2\n", RecordedAt: at,
	}}}
	if err := st.Save(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	rec := cache.Receipt{Device: d, Source: cache.SourceStored, Stored: true, Dimensions: []cache.DimensionReceipt{{Dimension: "neighbors", Status: evidence.StatusComplete, ObservedAt: at}}}
	if err := st.SetStatus(t.Context(), d.Mgmt, cache.Status{LastAttempt: at, LastSuccess: at, Receipt: &rec}); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestRuntimeStatusAndTopologyIsolateViews(t *testing.T) {
	t.Parallel()
	dialer := &fakeDialer{}
	r, out, diag := testRuntime(t, dialer)
	blue := saveRuntimeView(t, r, "blue")
	saveRuntimeView(t, r, "red")
	r.Source = inventory.Static{Records: []device.Device{blue}}
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"topology", "discover", "--select", "hostname=blue-alias"}, 0, "blue-peer"},
		{[]string{"topology", "discover", "--select", "hostname=red-alias"}, 1, ""},
		{[]string{"topology", "discover", "--exclude", "hostname=blue-alias"}, 1, ""},
		{[]string{"cache", "status", "--select", "hostname=blue-alias"}, 0, "neighbors"},
		{[]string{"cache", "status", "--select", "hostname=red-alias"}, 1, ""},
		{[]string{"cache", "status", "--exclude", "hostname=blue-alias"}, 1, ""},
	} {
		out.Reset()
		diag.Reset()
		args := tc.args
		args = append(args, "--quiet", "--json")
		code := r.Run(t.Context(), args)
		body := out.String()
		if code != tc.code || !json.Valid(out.Bytes()) || !strings.Contains(body, tc.want) || strings.Contains(body, "red-peer") || dialer.opened != 0 {
			t.Fatalf("%v exit %d: %s / %s", args, code, body, diag)
		}
		if code != 0 && (strings.Contains(body, "blue-peer") || strings.Contains(body, "neighbors")) {
			t.Fatalf("unselected evidence: %s", body)
		}
		if args[0] == "cache" && strings.Contains(body, "do-not-export") {
			t.Fatal("receipt leaked device labels")
		}
	}
}

func TestRuntimeStandaloneRequiresKeyedReceipt(t *testing.T) {
	t.Parallel()
	dialer := &fakeDialer{}
	r, out, diag := testRuntime(t, dialer)
	r.Source = nil
	dev := testDevice("1")
	legacy := capture.Capture{Host: dev.Mgmt, Prompt: "old#", Outputs: []capture.Output{{Command: "show cdp neighbors detail", Raw: "legacy-peer", RecordedAt: time.Now()}}}
	if err := snapshot.WriteDir(t.Context(), filepath.Join(r.topologySnapshot(), dev.Mgmt.String()), legacy); err != nil {
		t.Fatal(err)
	}
	args := []string{"topology", "discover", "--json", "--quiet"}
	if code := r.Run(t.Context(), args); code == 0 || strings.Contains(out.String(), "legacy-peer") {
		t.Fatal("used address-only capture")
	}
	saveRuntimeView(t, r, "blue")
	for _, cmd := range [][]string{args, {"cache", "status", "--json", "--quiet"}} {
		out.Reset()
		diag.Reset()
		if code := r.Run(t.Context(), cmd); code != 0 || !strings.Contains(out.String(), "neighbors") || strings.Contains(out.String(), "legacy-peer") || dialer.opened != 0 {
			t.Fatalf("%v exit %d: %s / %s", cmd, code, out, diag)
		}
	}
}
