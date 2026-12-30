package suite

import (
	"database/sql"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
)

func TestSuiteRejectsConflictedClaims(t *testing.T) {
	f := newLocationFixture(t)
	m := f.member(t, "drift", "192.0.2.2", "west", "blue", 101)
	m.Receipt.Dimensions[0].Commands[0].Identity = cache.IdentityMismatch
	m.Receipt.Dimensions[0] = cache.SummarizeCommands("commands", m.Receipt.Dimensions[0].Commands)
	m.Capture.Outputs[0].Identity = cache.IdentityMismatch
	m.Findings = []store.Finding{{DeviceKey: m.Receipt.DeviceKey(), Rule: "link", Status: "pass"}}
	f.publish(t, "drift", m)
	for _, tc := range []struct {
		name  string
		query func(input) (input, error)
	}{
		{"check", func(in input) (input, error) { return check(t.Context(), in) }},
		{"locate", func(in input) (input, error) { in["target"] = locateIP; return locate(t.Context(), in) }},
	} {
		for _, id := range []string{"", "drift"} {
			doc, err := tc.query(input{"collection": id})
			if err != nil {
				t.Fatal(err)
			}
			if doc["status"] != "partial" || len(doc["result"].([]input)) != 0 || !slices.ContainsFunc(doc["issues"].([]input), func(issue input) bool { return issue["code"] == "identity_conflict" }) {
				t.Errorf("%s/%s published a conflicting claim: %v", tc.name, id, doc)
			}
		}
	}
	ctx := (operator.Operation{}).WithDeviceAuthorization(t.Context(), func(string, device.Device) bool { return false })
	for _, call := range []func() (input, error){func() (input, error) { return check(ctx, input{}) }, func() (input, error) { return locate(ctx, input{"target": locateIP}) }} {
		doc, err := call()
		if err != nil {
			t.Fatal(err)
		}
		if len(doc["result"].([]input)) != 0 || slices.ContainsFunc(doc["issues"].([]input), func(issue input) bool { return issue["code"] == "identity_conflict" }) {
			t.Fatalf("unauthorized device leaked: %v", doc)
		}
	}
}

func TestMissingPinnedIdentityDoesNotUseInventory(t *testing.T) {
	f := newLocationFixture(t)
	ctx := t.Context()
	m := f.member(t, "lost", "192.0.2.3", "west", "blue", 101)
	m.Findings = []store.Finding{{DeviceKey: m.Receipt.DeviceKey(), Rule: "link", Status: "pass"}}
	f.publish(t, "lost", m)
	path, err := store.Path(f.root, "lab")
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.OpenWriter(ctx, path, "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "DELETE FROM private_members WHERE collection_id='lost'")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	locateRows(ctx, t, input{"target": locateIP}, "partial", 0, "observation_unverified")
	doc, err := check(ctx, input{})
	if err != nil {
		t.Fatal(err)
	}
	if doc["status"] != "partial" || len(doc["result"].([]input)) != 0 || !slices.ContainsFunc(doc["issues"].([]input), func(issue input) bool { return issue["code"] == "assessment_scope_unverified" }) {
		t.Fatalf("lost historical identity replaced with current inventory: %v", doc)
	}
}

func TestCurrentCheckRequiresTimelyAssessment(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		offset     time.Duration
	}{{"expired", "stale_evidence", -48 * time.Hour}, {"future", "time_unverified", 48 * time.Hour}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLocationFixture(t)
			now := f.at
			f.at = f.at.Add(tc.offset)
			m := f.member(t, "assessed", "192.0.2.1", "west", "blue", 101)
			m.Findings = []store.Finding{{DeviceKey: m.Receipt.DeviceKey(), ObservationID: m.Locations[0].ObservationID, Rule: "link", Status: "pass"}}
			f.at = now
			f.publish(t, "assessed", m)
			doc, err := check(t.Context(), input{"collection": "assessed"})
			if err != nil || doc["status"] != "ok" {
				t.Fatalf("historical: %v %v", doc, err)
			}
			doc, err = check(t.Context(), input{})
			if err != nil || doc["status"] != "partial" || !slices.ContainsFunc(doc["issues"].([]input), func(issue input) bool { return issue["code"] == tc.code }) {
				t.Fatalf("current: %v %v", doc, err)
			}
		})
	}
}

func TestCheckReplaysConfigurationBeforeSuggestingCollection(t *testing.T) {
	root := diagnosisRoot(t)
	ctx := t.Context()
	at := time.Now().UTC().Add(-time.Minute)
	d := device.Device{ID: "covered", Mgmt: netip.MustParseAddr("192.0.2.9"), Platform: "h3c"}
	output := capture.Output{Command: "running-config", Raw: "sysname covered\n", RecordedAt: at}
	m := store.Member{Device: d, Receipt: cache.Receipt{Device: d, Source: cache.SourceCollected, Stored: true},
		Capture: capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{output}}}
	m.Receipt.Dimensions = []cache.DimensionReceipt{cache.SummarizeCommands("configuration", []cache.CommandReceipt{{
		Command: output.Command, Digest: output.Digest(), ObservedAt: at, Source: cache.SourceCollected,
	}})}
	c := store.Collection{ID: "config-only", Module: "baseline", Started: at, Finished: at, Devices: []store.Member{m}}
	if err := store.Publish(ctx, root, "lab", c); err != nil {
		t.Fatal(err)
	}
	out := runDutyQuery(t, 1, "check", "--environment", "lab", "--collection", c.ID)
	if !strings.Contains(out, "只读复查") || !strings.Contains(out, "baseline.assess") || !strings.Contains(out, c.ID) || strings.Contains(out, "需授权补采") {
		t.Fatal(out)
	}
	for _, collection := range []string{"", c.ID} {
		doc, err := check(ctx, input{"environment": "lab", "collection": collection})
		if err != nil || doc["status"] != "partial" {
			t.Fatalf("%v %v", doc, err)
		}
		actions := doc["next_actions"].([]input)
		if len(actions) != 1 || actions[0]["operation"] != "baseline.assess" {
			t.Fatalf("expected fixed offline replay: %+v", actions)
		}
		args := actions[0]["arguments"].(input)
		cli := actions[0]["cli"].([]string)
		if args["device_key"] != m.Receipt.DeviceKey() || args["collection_id"] != c.ID || args["environment"] != "lab" ||
			!slices.Contains(cli, "baseline.assess") || slices.Contains(cli, "--collect") {
			t.Fatalf("wrong replay target: %+v", actions)
		}
	}
	for _, scope := range []input{{"environment": "lab", "select": []string{"id=missing"}}, {"environment": "empty", "select": []string{"site=hq"}}} {
		doc, err := check(ctx, scope)
		if err != nil || doc["status"] != "partial" || len(doc["next_actions"].([]input)) != 0 {
			t.Fatalf("no verified scope: %v %v", doc, err)
		}
	}
}
