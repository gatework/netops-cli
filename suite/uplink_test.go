package suite

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator/replay"
	store "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele"
)

type uplinkFixture struct {
	id, session, uptime, errors, peer, members, state string
	at                                                time.Time
	interfaceOffset                                   time.Duration
}

func uplinkFixtures() (uplinkFixture, uplinkFixture) {
	first := uplinkFixture{
		id: "s1", session: "one", at: time.Now().UTC().Add(-2 * time.Minute),
		uptime: "2 hours", errors: "4 input errors, 3 CRC, 0 frame, 0 overrun, 0 ignored",
		peer: "PRIVATE_SENTINEL", members: "Gi1/0/1(P)", state: portUp,
	}
	second := first
	second.id, second.session = "s2", "two"
	second.at, second.uptime = first.at.Add(time.Minute), "2 hours, 1 minute"
	second.errors = "7 input errors, 5 CRC, 0 frame, 0 overrun, 0 ignored"
	return first, second
}

func (f uplinkFixture) batch() store.Collection {
	b := portTelemetry(f.at, f.id, f.state)
	m := &b.Devices[0]
	raw := m.Capture.Outputs[0].Raw + "  " + f.errors + "\n"
	m.Capture.Outputs, m.Receipt.Dimensions = nil, nil
	add := func(command, text string, dims ...evidence.Dimension) {
		at := f.at
		if command == "show interfaces" {
			at = at.Add(f.interfaceOffset)
		}
		out := capture.Output{
			Command: command, Raw: text, RecordedAt: at,
			CollectionID: f.session, Identity: cache.IdentityMatched,
		}
		m.Capture.Outputs = append(m.Capture.Outputs, out)
		proof := cache.CommandReceipt{
			Command: command, ObservedAt: at, Source: cache.SourceCollected, Digest: out.Digest(),
			CollectionID: f.session, Identity: cache.IdentityMatched,
		}
		for _, dim := range dims {
			m.Receipt.Dimensions = append(m.Receipt.Dimensions, cache.SummarizeCommands(dim, []cache.CommandReceipt{proof}))
		}
	}
	add("show interfaces", raw, swtele.DimInterfaces, swtele.DimCounters)
	add("show version", "Cisco IOS Software, Version 15.2(4), RELEASE SOFTWARE\nsw uptime is "+f.uptime+"\n", swtele.DimSystem)
	add("show cdp neighbors detail", "Device ID: "+f.peer+"\nInterface: Gi1/0/1, Port ID (outgoing port): Gi1/0/2\n", swtele.DimNeighbors)
	add("show etherchannel summary", "Group  Port-channel  Protocol    Ports\n------+-------------+-----------+-----------------------------------------------\n81     Po81(SU)       LACP        "+f.members+"\n", swtele.DimAggregates)
	return b
}

func publishUplink(tb testing.TB, first, second uplinkFixture) input {
	tb.Helper()
	args := publishPortSamples(tb, first.batch(), second.batch())
	delete(args, "configuration_id")
	args["previous_id"], args["runtime_id"] = first.id, second.id
	return args
}

func callUplink(t *testing.T, args input) (uplinkCheck, input) {
	t.Helper()
	doc, err := checkUplink(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"PRIVATE_SENTINEL", "192.0.2.", "show interfaces", "Gi1/0/2", "uptime is", "input errors", "Po81", "Cisco IOS"} {
		if bytes.Contains(wire, []byte(token)) {
			t.Fatalf("private probe exposed: %s", token)
		}
	}
	r, ok := doc["result"].(uplinkCheck)
	if !ok || doc["schema"] != "netops.uplink.check.v1" || r.Environment != "lab" ||
		r.DeviceKey != args["device_key"] || r.PreviousID != args["previous_id"] || r.RuntimeID != args["runtime_id"] ||
		r.ServiceRecovery != "not_verified" || r.NextStep == "" {
		t.Fatalf("incorrect binding or unsupported service claim %s", wire)
	}
	return r, doc
}

func TestUplinkCounters(t *testing.T) {
	for _, tc := range []struct{ name, errors, status, assessment, crc, inputDelta string }{
		{"growth", "", "findings", "growth", "2", "3"},
		{"zero", "4 input errors, 3 CRC, 0 frame, 0 overrun, 0 ignored", "ok", "no_growth", "0", "0"},
		{"exact", "9007199254740999 input errors, 3 CRC, 0 frame, 0 overrun, 0 ignored", "findings", "growth", "0", "9007199254740995"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := uplinkFixtures()
			if tc.errors != "" {
				b.errors = tc.errors
			}
			args := publishUplink(t, a, b)
			r, doc := callUplink(t, args)
			if doc["status"] != tc.status || r.CounterAssessment != tc.assessment ||
				r.CRCDelta != tc.crc || r.InputErrorsDelta != tc.inputDelta ||
				r.NeighborComparison != "same" || r.AggregateComparison != "same" {
				t.Fatalf("wrong assessment %+v", doc)
			}
			var refs []string
			for _, batch := range []string{a.id, b.id} {
				for i := range 4 {
					refs = append(refs, store.ObservationID(batch, r.DeviceKey, i))
				}
			}
			if r.Previous == nil || r.Runtime == nil || !slices.Equal(doc["evidence"].([]string), refs) ||
				!slices.Equal(r.Previous.ObservationIDs, refs[:4]) || !slices.Equal(r.Runtime.ObservationIDs, refs[4:]) {
				t.Fatalf("missing or duplicate cross-dimension proof %+v", doc)
			}
		})
	}
}

func requireUplinkGap(t *testing.T, args input, gap string) {
	t.Helper()
	r, doc := callUplink(t, args)
	issues := doc["issues"].([]input)
	if doc["status"] != "partial" || r.CounterAssessment != "unknown" || r.CRCDelta != "" || r.InputErrorsDelta != "" ||
		!slices.ContainsFunc(issues, func(i input) bool { return i["code"] == "swtele."+gap }) {
		t.Fatalf("expected %s gap without inferred growth %+v", gap, doc)
	}
}

func TestUplinkEvidenceGaps(t *testing.T) {
	for _, tc := range []struct {
		name, gap string
		edit      func(a, b *uplinkFixture)
	}{
		{"same session", "session_reused", func(a, b *uplinkFixture) { b.session = a.session }},
		{"reversed", "time_order", func(a, b *uplinkFixture) { a.at, b.at = b.at, a.at }},
		{"equal time", "time_order", func(a, b *uplinkFixture) { b.at = a.at }},
		{"windows touch", "time_order", func(_, b *uplinkFixture) { b.interfaceOffset = -time.Minute }},
		{"overlap", "time_order", func(a, _ *uplinkFixture) { a.interfaceOffset = 61 * time.Second }},
		{"batch skew", "observation_time_skew", func(a, _ *uplinkFixture) { a.interfaceOffset = -joinWindow - time.Second }},
		{"earliest stale", "stale_evidence", func(a, _ *uplinkFixture) {
			a.at = time.Now().Add(-24*time.Hour + time.Minute)
			a.interfaceOffset = -2 * time.Minute
		}},
		{"reboot within first batch", "uptime_unverified", func(a, b *uplinkFixture) {
			a.interfaceOffset = -2 * time.Minute
			a.uptime, b.uptime = "1 minute", "2 minutes"
		}},
		{"stalled clock", "uptime_unverified", func(a, b *uplinkFixture) { b.uptime = a.uptime }},
		{"future", "time_unverified", func(_, b *uplinkFixture) { b.at = time.Now().Add(time.Hour) }},
		{"stale", "stale_evidence", func(a, _ *uplinkFixture) { a.at = a.at.Add(-48 * time.Hour) }},
		{"reboot", "uptime_unverified", func(_, b *uplinkFixture) { b.uptime = "1 minute" }},
		{"clock drift", "uptime_unverified", func(_, b *uplinkFixture) { b.uptime = "3 hours" }},
		{"reset despite input growth", "counter_reset", func(_, b *uplinkFixture) { b.errors = strings.Replace(b.errors, "5 CRC", "0 CRC", 1) }},
		{"no counters", "counter_missing", func(_, b *uplinkFixture) { b.errors = "" }},
		{"link down", "port_inactive", func(_, b *uplinkFixture) { b.state = portDown }},
		{"peer", "neighbor_changed", func(_, b *uplinkFixture) { b.peer = "other" }},
		{"ambiguous peer", "neighbor_unverified", func(_, b *uplinkFixture) {
			b.peer += "\nInterface: Gi1/0/1, Port ID (outgoing port): Gi1/0/3\nDevice ID: second"
		}},
		{"peer address changed", "neighbor_changed", func(_, b *uplinkFixture) { b.peer += "\n  IP address: 192.0.2.9" }},
		{"member added", "aggregate_changed", func(_, b *uplinkFixture) { b.members += " Gi1/0/3(P)" }},
		{"member unselected", "aggregate_unverified", func(_, b *uplinkFixture) { b.members = "Gi1/0/1(D)" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := uplinkFixtures()
			tc.edit(&a, &b)
			samples, gap := decodeFixtures(t, a, b)
			if gap != "" {
				if gap != tc.gap {
					t.Fatalf("unexpected coverage gap %s, want %s", gap, tc.gap)
				}
				return
			}
			task := newOutcome("uplink.check")
			r := uplinkCheck{CounterAssessment: "unknown"}
			r.compare(samples[0], samples[1], task)
			if task.status != "partial" || r.CounterAssessment != "unknown" || r.CRCDelta != "" || r.InputErrorsDelta != "" ||
				!slices.ContainsFunc(task.issues, func(i input) bool { return i["code"] == "swtele."+tc.gap }) {
				t.Fatalf("expected gap %s, got %+v %+v", tc.gap, r, task.issues)
			}
		})
	}
}

func decodeFixtures(t *testing.T, a, b uplinkFixture) ([2]runtimeSample, string) {
	t.Helper()
	var samples [2]runtimeSample
	timing := newDiagnosisTiming(nil, false)
	for i, f := range []uplinkFixture{a, b} {
		m := f.batch().Devices[0]
		req := replay.Request{Ref: store.CollectionRef{ID: f.id, Module: "swtele", Environment: "lab"}, DeviceKey: m.Receipt.DeviceKey(), Member: m}
		s, gap, err := decodeUplink(t.Context(), req, "Gi1/0/1", timing)
		if err != nil {
			t.Fatal(err)
		}
		if gap != "" {
			return samples, gap
		}
		samples[i] = s
	}
	return samples, ""
}

func TestUplinkMembershipOrderAndTiming(t *testing.T) {
	a, b := uplinkFixtures()
	a.members = "Gi1/0/1(P) Gi1/0/3(P)"
	b.members = "Gi1/0/3(P) Gi1/0/1(P)"
	a.interfaceOffset = -joinWindow
	samples, gap := decodeFixtures(t, a, b)
	if gap != "" {
		t.Fatal(gap)
	}
	task := newOutcome("uplink.check")
	r := uplinkCheck{}
	delta := r.compare(samples[0], samples[1], task)
	if task.status != "ok" || r.AggregateComparison != "same" || delta != (uplinkDelta{2, 3}) {
		t.Fatalf("reordering or inclusive join window suppressed a valid comparison %+v %+v", r, task.issues)
	}
}

func TestUplinkPinsAndBarrier(t *testing.T) {
	a, b := uplinkFixtures()
	args := publishUplink(t, a, b)
	args["runtime_id"] = a.id
	requireUplinkGap(t, args, "session_reused")
	args["runtime_id"] = "missing"
	requireUplinkGap(t, args, "member_unavailable")
	args["runtime_id"] = b.id
	layout, name, _, err := database(t.Context(), "lab")
	if err != nil {
		t.Fatal(err)
	}
	layout.App = "baseline"
	for _, end := range []time.Time{{}, a.at.Add(time.Second)} {
		if err := store.RecordChangeBoundary(t.Context(), layout.ChangeRoot(name), "write", []device.Device{a.batch().Devices[0].Device}, end, nil); err != nil {
			t.Fatal(err)
		}
	}
	requireUplinkGap(t, args, "change_invalidated")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if doc, err := checkUplink(ctx, args); !errors.Is(err, context.Canceled) || doc != nil {
		t.Fatalf("cancellation lost %v %v", doc, err)
	}
}

func TestUplinkProofs(t *testing.T) {
	for _, tc := range []struct {
		name, gap string
		edit      func(r *cache.Receipt)
	}{
		{"reused", "independent_observation_required", func(r *cache.Receipt) { r.Dimensions[2].Commands[0].Source = cache.SourceReused }},
		{"fallback", "independent_observation_required", func(r *cache.Receipt) { r.Dimensions[4].Commands[0].Source = cache.SourceFallback }},
		{"mix", "mixed_session", func(r *cache.Receipt) { r.Dimensions[3].Commands[0].CollectionID = "other" }},
		{"partial", "counters_incomplete", func(r *cache.Receipt) { r.Dimensions[1].Status = evidence.StatusPartial }},
		{"missing", "aggregates_unavailable", func(r *cache.Receipt) { r.Dimensions = r.Dimensions[:4] }},
		{"duplicate", "system_incomplete", func(r *cache.Receipt) { r.Dimensions = append(r.Dimensions, r.Dimensions[2]) }},
		{"point lookup", "unsupported_probe", func(r *cache.Receipt) { r.Dimensions[0].Commands[0].Command = "show interfaces Gi1/0/1" }},
		{"forged time summary", "receipt_unverified", func(r *cache.Receipt) { r.Dimensions[0].ObservedAt = r.Dimensions[0].ObservedAt.Add(time.Minute) }},
		{"duplicate command", "command_ambiguous", func(r *cache.Receipt) { d := &r.Dimensions[2]; d.Commands = append(d.Commands, d.Commands[0]) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := uplinkFixtures()
			m := a.batch().Devices[0]
			tc.edit(&m.Receipt)
			commands, _, gap := runtimeProbes(replay.Request{Member: m}, uplinkDimensions()...)
			if gap != tc.gap || len(commands) != 0 {
				t.Fatalf("invalid proof accepted %v %s", commands, gap)
			}
		})
	}
}
