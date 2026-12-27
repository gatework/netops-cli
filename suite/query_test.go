package suite_test

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/bam-cli/registration"
	"github.com/gatework/netops-cli/suite"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
)

func TestPinnedCollectionAndIPAM(t *testing.T) {
	home := t.TempDir()
	t.Setenv("GATEWORK_DATA_HOME", home)
	root := bootstrap.VersionedDir(home)
	t.Setenv("GATEWORK_CONFIG_HOME", t.TempDir())
	t.Setenv("GATEWORK_ENVIRONMENT", "lab")
	now := time.Now().UTC()
	dev := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.8"), Site: "hq", Platform: "h3c"}
	key := cache.DeviceKey(dev, "")
	obs := store.Collection{ID: "first", Module: "wireless", Started: now, Finished: now, Devices: []store.Member{indexMember(dev)}, Locations: []store.Location{{DeviceKey: key, Subject: "00:11:22:33:44:55", Location: "ap1", Kind: "wireless_client", ObservedAt: now}}, Findings: []store.Finding{{DeviceKey: key, Rule: "rf.test", Status: "fail", Severity: "high"}}}
	if err := store.Publish(t.Context(), root, "lab", obs); err != nil {
		t.Fatal(err)
	}
	ip := "192.0.2.20"
	path := filepath.Join(root, "lab.sqlite")
	if _, err := registration.Save(t.Context(), path, "lab", registration.Lookup{Subject: ip, Server: "bam", ConfigurationID: 7, ObservedAt: now, Addresses: []registration.Address{{Address: ip, MAC: "00:11:22:33:44:55"}}}); err != nil {
		t.Fatal(err)
	}
	catalog := suite.Operations()
	ctx := t.Context()
	invoke := func(id string, params map[string]any) map[string]any {
		t.Helper()
		for _, op := range catalog {
			if op.ID == id {
				result, err := op.Invoke(ctx, params)
				if err != nil {
					t.Fatal(err)
				}
				return result
			}
		}
		t.Fatalf("missing %s", id)
		return nil
	}
	count := func(doc map[string]any, n int, status string) {
		t.Helper()
		rows, ok := doc["result"].([]map[string]any)
		if !ok || len(rows) != n || doc["status"] != status {
			t.Fatalf("got %v", doc)
		}
	}
	page := invoke("netops.locate", map[string]any{"target": ip, "limit": 1})
	count(page, 1, "ok")
	if page["pagination"].(map[string]any)["next_offset"] != 1 {
		t.Fatalf("missing second page: %v", page["pagination"])
	}
	last := invoke("netops.locate", map[string]any{"target": ip, "limit": 1, "offset": 1})
	count(last, 1, "ok")
	if last["pagination"].(map[string]any)["next_offset"] != nil || last["result"].([]map[string]any)[0]["module"] == page["result"].([]map[string]any)[0]["module"] {
		t.Fatal("second page repeated or did not finish")
	}
	count(invoke("netops.locate", map[string]any{"target": ip}), 2, "ok")
	count(invoke("netops.locate", map[string]any{"target": ip, "collection": "first"}), 0, "partial")
	count(invoke("netops.check", map[string]any{"select": []string{"site=hq"}}), 1, "findings")
	ctx = (operator.Operation{}).WithDeviceAuthorization(t.Context(), func(m string, d device.Device) bool { return m == "wireless" && d.Site == "hq" })
	count(invoke("netops.locate", map[string]any{"target": ip}), 0, "partial")
	count(invoke("netops.locate", map[string]any{"target": "00:11:22:33:44:55", "collection": "first"}), 1, "ok")
	count(invoke("netops.check", nil), 1, "findings")
	ctx = (operator.Operation{}).WithDeviceAuthorization(t.Context(), func(_ string, d device.Device) bool { return d.Site == "branch" })
	count(invoke("netops.check", nil), 0, "partial")
	count(invoke("netops.locate", map[string]any{"target": "00:11:22:33:44:55", "collection": "first"}), 0, "partial")
	ctx = t.Context()
	obs.ID = "second"
	obs.Finished = now.Add(time.Second)
	obs.Locations = nil
	obs.Findings = nil
	if err := store.Publish(t.Context(), root, "lab", obs); err != nil {
		t.Fatal(err)
	}
	count(invoke("netops.locate", map[string]any{"target": "00:11:22:33:44:55"}), 0, "partial")
	count(invoke("netops.locate", map[string]any{"target": "00:11:22:33:44:55", "collection": "first"}), 1, "ok")
	count(invoke("netops.check", map[string]any{"exclude": []string{"site=hq"}}), 0, "partial")
	obs.ID = "stale"
	obs.Finished = now.Add(2 * time.Second)
	obs.Locations = []store.Location{{DeviceKey: key, Subject: "192.0.2.25", Location: "ap1", Kind: "wireless_client", ObservedAt: now.Add(-48 * time.Hour)}}
	if err := store.Publish(t.Context(), root, "lab", obs); err != nil {
		t.Fatal(err)
	}
	doc := invoke("netops.locate", map[string]any{"target": "192.0.2.25"})
	actions := doc["next_actions"].([]map[string]any)
	if len(actions) != 1 || actions[0]["operation"] != "wireless.collect" {
		t.Fatalf("missing scoped refresh: %+v", actions)
	}
	scope := actions[0]["arguments"].(map[string]any)
	if ips, ok := scope["select"].([]string); !ok || len(ips) != 1 || ips[0] != dev.Mgmt.String() {
		t.Fatalf("refresh scope: %+v", scope)
	}

}
