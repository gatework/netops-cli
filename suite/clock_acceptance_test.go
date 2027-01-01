package suite

import (
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/operator/replay"
	store "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele"
)

func TestClockAcceptanceUsesSuiteDecoder(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC()
	member := func(s portSample) replay.Request {
		batch := s.collection()
		m := batch.Devices[0]
		return replay.Request{Ref: store.CollectionRef{Environment: "lab", Module: batch.Module, ID: batch.ID}, DeviceKey: m.Receipt.DeviceKey(), Member: m}
	}
	cfg := member(portSample{"b1", "baseline", "running-config", inspectionConfig, "configuration", at})
	for _, tc := range []struct{ name, raw, state, comparison string }{
		{"matched", ntpSync, "synchronized", "matched"},
		{"mismatch", strings.ReplaceAll(ntpSync, ".2.2", ".2.3"), "synchronized", "mismatch"},
		{"unsynchronized", "Clock is unsynchronized, stratum 16, no reference clock", "unsynchronized", "unknown"},
		{"conflict", ntpSync + ntpSync, "", ""},
		{"other_device", ntpSync, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			run := member(portSample{"time", "swtele", "show ntp status", tc.raw, swtele.DimNTP, at})
			if tc.name == "other_device" {
				run.DeviceKey += "different"
			}
			state, comparison, gap, err := InspectClockPair(t.Context(), cfg, run)
			if err != nil || state != tc.state || comparison != tc.comparison || (gap == "") != (state != "") {
				t.Fatalf("state=%q comparison=%q gap=%q err=%v", state, comparison, gap, err)
			}
		})
	}
}
