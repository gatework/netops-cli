package suite

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/swtele"
	telemetry "github.com/gatework/swtele/operator"
)

func TestWirelessDutyNeedsUniqueUpstream(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	for _, test := range []string{"proved", "other-mac", "gap", "ambiguous", "different-switch", "too-old", "future", "other-collection"} {
		t.Run(test, func(t *testing.T) {
			t.Parallel()
			items := []patrol.Item{}
			for _, mac := range []string{"02:00:00:00:00:01", "02:00:00:00:00:01", "02:00:00:00:00:02"} {
				items = append(items, patrol.Item{Correlation: &patrol.Correlation{Endpoint: mac}, ObservedAt: now, Status: "fail"})
			}
			calls := 0
			locate := func(_ context.Context, req telemetry.LocateCollectionRequest) (telemetry.CollectionLocation, error) {
				calls++
				if req.CollectionID != "frozen" || !req.InspectAccess {
					t.Fatal("unbound round")
				}
				p := telemetry.PortObservation{DeviceKey: "switch", Interface: "GigabitEthernet1/0/48", ObservedAt: now, ObservationID: "port", State: "up", Evidence: []string{"port", "neighbors"}}
				r := telemetry.CollectionLocation{CollectionID: "frozen", Status: "ok", AccessChecked: true, AccessFDB: "fdb",
					AccessPort: telemetry.PortObservation{DeviceKey: "switch", ObservationID: "access", ObservedAt: now}, Uplinks: []telemetry.PortObservation{p}}
				r.Location.MAC, _ = swtele.ParseMAC(req.Target)
				switch test {
				case "other-mac":
					r.Location.MAC, _ = swtele.ParseMAC("02:00:00:00:00:09")
				case "gap":
					r.AccessGaps = []string{"uplink_unverified"}
				case "ambiguous":
					r.Uplinks = append(r.Uplinks, p)
				case "different-switch":
					r.AccessPort.DeviceKey = "peer"
				case "too-old":
					r.Uplinks[0].ObservedAt = now.Add(-6 * time.Minute)
				case "future":
					r.Uplinks[0].ObservedAt = now.Add(time.Second)
				case "other-collection":
					r.CollectionID = "unrelated"
				}
				return r, nil
			}
			if err := joinDutyUplinks(t.Context(), &patrol.Report{Items: items}, patrol.Round{Collection: "frozen", Finished: now}, "path", now, locate); err != nil || calls != 2 {
				t.Fatal(calls, err)
			}
			for _, i := range items {
				if (i.Correlation.Uplink != "") != (test == "proved") || (len(i.Correlation.UplinkEvidence) > 0) != (test == "proved") {
					t.Fatal(i.Correlation)
				}
			}
		})
	}
}

func TestWirelessDutyUplinkBudgetRetainsEveryFinding(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	var r patrol.Report
	for i := range 9 {
		endpoint := fmt.Sprintf("02:00:00:00:00:%02x", i)
		r.Items = append(r.Items, patrol.Item{Correlation: &patrol.Correlation{Endpoint: endpoint}, Status: "fail", ObservedAt: now})
	}
	err := joinDutyUplinks(t.Context(), &r, patrol.Round{Finished: now}, "path", now, nil)
	if err != nil || len(r.Items) != 9 || len(r.Gaps) != 1 || r.Gaps[0] != "uplink_join_budget" {
		t.Fatal(err, r.Gaps, len(r.Items))
	}
}
