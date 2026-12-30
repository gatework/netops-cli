package suite

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
)

func TestCompareFabricLegacyRecovery(t *testing.T) {
	root := diagnosisRoot(t)
	now := time.Now().UTC()
	d := device.Device{ID: "leaf", Name: "leaf", Platform: "cisco_nxos", Mgmt: netip.MustParseAddr("192.0.2.11")}
	for i, id := range []string{"a", "b"} {
		ts := now.Add(time.Duration(i-2) * time.Minute)
		rc := cache.Receipt{Device: d, Source: cache.SourceStored, Stored: true}
		o := capture.Output{Command: "show running-config", Raw: "hostname leaf\ninterface Ethernet1/7\n  switchport\n", RecordedAt: ts}
		rc.Dimensions = []cache.DimensionReceipt{{Dimension: "configuration", Status: "complete", Source: rc.Source, ObservedAt: ts, Commands: []cache.CommandReceipt{{Command: o.Command, Digest: o.Digest(), ObservedAt: ts, Source: rc.Source}}}}
		m := store.Member{Device: d, Receipt: rc, Capture: capture.Capture{Host: d.Mgmt, DeviceKey: rc.DeviceKey(), Outputs: []capture.Output{o}}}
		if err := store.Publish(t.Context(), root, "lab", store.Collection{ID: id, Module: "fabric", Started: ts, Finished: ts, Devices: []store.Member{m}}); err != nil {
			t.Fatal(err)
		}
		row := assess.Observation{Rule: "legacy", Subject: "port", DeviceKey: rc.DeviceKey(), ObservedAt: ts, Policy: "obsolete", Status: "fail", ObservationID: store.ObservationID(id, rc.DeviceKey(), 0)}
		if i == 1 {
			row.Status = "pass"
		}
		if err := store.PublishOutcomes(t.Context(), root, "lab", id, []assess.Observation{row}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Compare(t.Context(), "lab", "fabric", "a", "b")
	if err != nil || len(got.Changes) != 1 || got.Changes[0].State != "incomparable" || got.Changes[0].Reason != "policy_changed" {
		t.Fatal(got, err)
	}
	op := compareOperation()
	modules := op.InputSchema["properties"].(input)["module"].(input)["enum"].([]string)
	if !slices.Equal(modules, []string{"baseline", "fabric", "swtele", "wireless"}) {
		t.Fatal(modules)
	}
	validate := operator.InputValidator(op.InputSchema)
	if err := validate(input{"module": "firemon", "before": "a", "after": "b"}); !errors.Is(err, operator.ErrArguments) {
		t.Fatal("advertised unsupported comparison", err)
	}
}
