package suite

import (
	"database/sql"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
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
