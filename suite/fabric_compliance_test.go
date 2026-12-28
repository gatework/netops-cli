package suite

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	fabric "github.com/gatework/fabric/operator"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
)

func TestFabricCompliancePinnedSources(t *testing.T) {
	root := diagnosisRoot(t)
	d := device.Device{ID: "switch-sealed", Platform: "cisco_nxos", Mgmt: netip.MustParseAddr("192.0.2.37")}
	at := time.Now().UTC().Add(-time.Minute)
	key := cache.DeviceKey(d, "")
	const body = "hostname leaf-sealed\ninterface Ethernet1/1"
	publish := func(module, id, raw string, when time.Time) {
		t.Helper()
		command := "running-config"
		if module == "fabric" {
			command = nxos.RunningConfig
		}
		out := capture.Output{Command: command, Raw: raw, RecordedAt: when, CollectionID: id, Identity: cache.IdentityMatched}
		proof := cache.CommandReceipt{Command: command, Digest: out.Digest(), ObservedAt: when, CollectionID: id, Identity: cache.IdentityMatched, Source: cache.SourceCollected}
		dim := cache.DimensionReceipt{Identity: cache.IdentityMatched, Dimension: "configuration", Status: evidence.StatusComplete, Source: cache.SourceCollected, ObservedAt: when, Commands: []cache.CommandReceipt{proof}}
		m := store.Member{Device: d, Receipt: cache.Receipt{Device: d, Source: cache.SourceCollected, Stored: true, Identity: cache.IdentityMatched, Dimensions: []cache.DimensionReceipt{dim}}, Capture: capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{out}}}
		if err := store.Publish(t.Context(), root, "lab", store.Collection{ID: id, Module: module, Started: when, Finished: when, Devices: []store.Member{m}}); err != nil {
			t.Fatal(err)
		}
	}
	publish("fabric", "fabric-batch", nxos.RunningConfig+"\r\n"+body, at)
	publish("baseline", "policy-batch", body, at)
	publish("baseline", "other", body+"\nshutdown", at)
	publish("baseline", "old", body, at.Add(-25*time.Hour))
	rows := []assess.Observation{{DeviceKey: key, Subject: "subject-sealed", Rule: "rule-sealed", Policy: "policy-sealed", Status: "fail", Severity: "high", ObservedAt: at, ObservationID: store.ObservationID("policy-batch", key, 0)}}
	if err := store.PublishOutcomes(t.Context(), root, "lab", "policy-batch", rows); err != nil {
		t.Fatal(err)
	}
	op := fabricComplianceOperation()
	reg, err := operator.NewRegistry([]operator.Operation{op})
	if err != nil {
		t.Fatal(err)
	}
	caller := operator.Caller{Managed: true, Environment: "lab", TokenID: "one", Actor: "user", Key: make([]byte, 32)}
	ctx := operator.WithCaller(t.Context(), caller)
	alias := fabric.DeviceReference(caller, key)
	invoke := func(call context.Context, baseline, subject string) (input, error) {
		return reg.Call(call, op.ID, input{"environment": "lab", "fabric_collection_id": "fabric-batch", "baseline_collection_id": baseline, "subject_id": subject}, nil)
	}
	if _, err := invoke(ctx, "policy-batch", alias); !errors.Is(err, operator.ErrDenied) {
		t.Fatalf("managed caller lacks device scope: %v", err)
	}
	for _, tc := range []struct{ baseline, subject, deny, status, want string }{
		{"policy-batch", alias, "", "findings", `"fail":1`},
		{"policy-batch", alias, "baseline", "partial", "source_unavailable"},
		{"policy-batch", alias, "fabric", "partial", "source_unavailable"},
		{"policy-batch", "foreign", "", "partial", "source_unavailable"},
		{"other", alias, "", "partial", "configuration_unmatched"},
		{"old", alias, "", "partial", "configuration_time_unverified"},
		{"absent", alias, "", "partial", "source_unavailable"},
	} {
		t.Run(tc.baseline+"-"+tc.deny, func(t *testing.T) {
			scoped := op.WithDeviceAuthorization(ctx, func(module string, dev device.Device) bool { return dev.ID == d.ID && module != tc.deny })
			doc, err := invoke(scoped, tc.baseline, tc.subject)
			raw, _ := json.Marshal(doc)
			if err != nil || doc["status"] != tc.status || !strings.Contains(string(raw), tc.want) {
				t.Fatalf("wrong correlation: %v %s", err, raw)
			}
			for _, private := range []string{"sealed", key, d.Mgmt.String()} {
				if strings.Contains(string(raw), private) {
					t.Error("exposed private identity or configuration")
				}
			}
		})
	}
}

func TestFabricComplianceNoFalsePass(t *testing.T) {
	for _, status := range []string{"waived", "unsupported", "pass", "fail", "unknown"} {
		result := newOutcome("fabric.compliance")
		report := complianceReport{Counts: map[string]int{}}
		report.count(result, []assess.Observation{{Status: status}}, "expected")
		if result.status != "partial" {
			t.Errorf("%s without proof: %s", status, result.status)
		}
	}
}
