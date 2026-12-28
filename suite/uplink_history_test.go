package suite

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	store "github.com/gatework/netops/v2/store/environment"
)

func failedUplinkAttempt(dev device.Device, at time.Time) store.Member {
	return store.Member{
		Device: dev, Receipt: cache.Receipt{
			Device: dev, Source: cache.SourceUnavailable, LastAttempt: at, Failure: "timeout",
		},
	}
}

func TestUplinkRetainedAdjacency(t *testing.T) {
	for _, tc := range []struct {
		name    string
		allowed bool
	}{
		{"success", false},
		{"failed", false},
		{"unrelated device", true},
		{"archive order reversed", false},
		{"different provider", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := uplinkFixtures()
			first, last := a.batch(), b.batch()
			middle := portTelemetry(a.at.Add(30*time.Second), "middle", portUp)
			dev := middle.Devices[0].Device
			switch tc.name {
			case "failed":
				middle.Devices[0] = failedUplinkAttempt(dev, middle.Finished)
			case "unrelated device":
				dev.ID = "other"
				dev.Mgmt = netip.MustParseAddr("192.0.2.2")
				middle.Devices[0] = failedUplinkAttempt(dev, middle.Finished)
			case "different provider":
				middle = portConfiguration(middle.Finished, "no shutdown")
			case "archive order reversed":
				middle = portConfiguration(middle.Finished, "no shutdown")
				first.Finished = last.Finished.Add(time.Second)
			}
			args := publishPortSamples(t, first, middle, last)
			delete(args, "configuration_id")
			args["previous_id"], args["runtime_id"] = a.id, b.id
			r, doc := callUplink(t, args)
			if tc.allowed {
				if doc["status"] != "findings" || r.CounterAssessment != "growth" || r.CRCDelta != "2" {
					t.Fatalf("unrelated batch blocked an adjacent pair %+v", doc)
				}
				return
			}
			issues := doc["issues"].([]input)
			if doc["status"] != "partial" || len(issues) != 1 || issues[0]["code"] != "swtele.non_adjacent_batches" ||
				r.NextStep != "select_adjacent_runtime_batches" || r.NeighborComparison != "unknown" || r.AggregateComparison != "unknown" ||
				r.CounterAssessment != "unknown" || r.CRCDelta != "" || r.InputErrorsDelta != "" {
				t.Fatalf("claimed growth across a gap in device history %+v", doc)
			}
		})
	}
}

// Include two full sets of historical member headers. The 999 unrelated
// devices have failed receipts so this measures lookup, not payload size.
func BenchmarkUplinkRetainedPair(b *testing.B) {
	a, z := uplinkFixtures()
	first, last := a.batch(), z.batch()
	addr := netip.MustParseAddr("10.0.0.1")
	for i := range 999 {
		d := device.Device{ID: fmt.Sprintf("switch-%d", i), Mgmt: addr, Platform: "cisco_ios", Vendor: "ios"}
		first.Devices = append(first.Devices, failedUplinkAttempt(d, a.at))
		last.Devices = append(last.Devices, failedUplinkAttempt(d, z.at))
		addr = addr.Next()
	}
	args := publishPortSamples(b, first, last)
	delete(args, "configuration_id")
	args["previous_id"], args["runtime_id"] = a.id, z.id
	b.ReportAllocs()
	for b.Loop() {
		doc, err := checkUplink(b.Context(), args)
		if err != nil || doc["status"] != "findings" {
			b.Fatalf("invalid comparison %v %v", doc, err)
		}
	}
}
