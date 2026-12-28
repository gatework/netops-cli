package suite

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/netops/v2/device"
	store "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele"
)

// The caller chooses the port. Neither its role nor end-to-end availability
// can be established from two local observations. Represent uint64 deltas as
// decimal strings so JSON clients can distinguish exact zero from no result.
type uplinkCheck struct {
	Environment         string       `json:"environment"`
	DeviceKey           string       `json:"device_key"`
	PreviousID          string       `json:"previous_id"`
	RuntimeID           string       `json:"runtime_id"`
	Previous            *portRuntime `json:"previous,omitempty"`
	Runtime             *portRuntime `json:"runtime,omitempty"`
	NeighborComparison  string       `json:"neighbor_comparison"`
	AggregateComparison string       `json:"aggregate_comparison"`
	CounterAssessment   string       `json:"counter_assessment"`
	CRCDelta            string       `json:"crc_delta,omitempty"`
	InputErrorsDelta    string       `json:"input_errors_delta,omitempty"`
	ServiceRecovery     string       `json:"service_recovery"`
	NextStep            string       `json:"next_step"`
}

func checkUplink(ctx context.Context, args input) (input, error) {
	scope, err := openInspection(ctx, args)
	if err != nil {
		return nil, err
	}
	ctx = store.WithPrivateEnvironment(ctx, scope.name)
	r := uplinkCheck{
		Environment: scope.name, DeviceKey: scope.deviceKey,
		PreviousID: property(args, "previous_id"), RuntimeID: property(args, "runtime_id"),
		NeighborComparison: "unknown", AggregateComparison: "unknown",
		CounterAssessment: "unknown", ServiceRecovery: "not_verified",
	}
	t := newOutcome("uplink.check")
	sources := []portPin{{module: "swtele", id: r.PreviousID}, {module: "swtele", id: r.RuntimeID}}
	var samples [2]runtimeSample
	if r.PreviousID == r.RuntimeID {
		t.gap("swtele.session_reused")
	} else {
		for i := range sources {
			samples[i], err = readUplink(ctx, scope, &sources[i], property(args, "port"), t)
			if err != nil {
				return nil, err
			}
		}
		if err := scope.checkBoundaries(ctx, sources, t); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.Previous, r.Runtime = samples[0].runtime, samples[1].runtime
	if len(t.issues) == 0 {
		delta := r.compare(samples[0], samples[1], t)
		if len(t.issues) == 0 {
			if err := r.confirm(ctx, scope.path, delta, t); err != nil {
				return nil, err
			}
		}
	}
	if len(t.issues) != 0 {
		r.NextStep = uplinkGapStep(t.issues)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	doc := t.document()
	doc["result"] = r
	return doc, nil
}

func uplinkGapStep(issues []input) string {
	for _, issue := range issues {
		switch issue["code"] {
		case "swtele.non_adjacent_batches":
			return "select_adjacent_runtime_batches"
		case "swtele.session_reused", "swtele.time_order", "swtele.mixed_session",
			"swtele.uptime_unverified", "swtele.counter_reset", "swtele.counter_missing":
			return "select_two_independent_samples"
		case "swtele.identity_changed", "swtele.neighbor_changed", "swtele.neighbor_unverified",
			"swtele.aggregate_changed", "swtele.aggregate_unverified", "swtele.port_inactive":
			return "verify_port_and_peer"
		}
	}
	return portGapStep(issues)
}

type uplinkDelta struct {
	crc, errors uint64
}

func (r *uplinkCheck) compare(before, after runtimeSample, t *taskResult) (delta uplinkDelta) {
	elapsed := after.device.SampleInterval(before.device, swtele.DimCounters)
	switch {
	case before.session == after.session:
		t.gap("swtele.session_reused")
		return
	case !before.runtime.LastObservedAt.Before(after.runtime.FirstObservedAt) || elapsed <= 0:
		t.gap("swtele.time_order")
		return
	case before.device.System.Serial != after.device.System.Serial || before.port.MAC != after.port.MAC ||
		before.port.Index != after.port.Index || before.port.Key() != after.port.Key():
		t.gap("swtele.identity_changed")
		return
	case !sameBoot(before, after):
		t.gap("swtele.uptime_unverified")
		return
	}

	r.NeighborComparison = compareUplinkPeers(before, after)
	r.AggregateComparison = compareUplinkGroups(before, after)
	if r.NeighborComparison != "same" {
		t.gap("swtele.neighbor_" + r.NeighborComparison)
	}
	if r.AggregateComparison != "same" {
		t.gap("swtele.aggregate_" + r.AggregateComparison)
	}
	if !before.active() || !after.active() {
		t.gap("swtele.port_inactive")
	}
	if len(t.issues) != 0 {
		return
	}
	a, b := before.port.Counters, after.port.Counters
	crc := swtele.CounterDelta(a.CRC, b.CRC, elapsed)
	input := swtele.CounterDelta(a.In.Errors, b.In.Errors, elapsed)
	switch {
	case crc.Reset || input.Reset || otherCounterReset(a, b, elapsed):
		t.gap("swtele.counter_reset")
	case !crc.Delta.OK || !input.Delta.OK:
		t.gap("swtele.counter_missing")
	default:
		delta = uplinkDelta{crc: crc.Delta.V, errors: input.Delta.V}
	}
	return delta
}

// Check adjacency only for otherwise comparable samples. Scope the cursor
// to this device before limiting the page. Failed attempts interrupt the
// sequence too. A retained pair cannot attest to purged or missing history.
func (r *uplinkCheck) confirm(ctx context.Context, path string, delta uplinkDelta, t *taskResult) error {
	ref := store.CollectionRef{Environment: r.Environment, Module: "swtele", ID: r.RuntimeID}
	page, err := store.ListScopedBatches(ctx, path, ref, 1, func(d device.Device) bool {
		return swtele.ObservationKey(d) == r.DeviceKey
	})
	if err != nil && !errors.Is(err, store.ErrReplayUnavailable) {
		return err
	}
	if len(page) != 1 || page[0].ID != r.PreviousID {
		r.NeighborComparison, r.AggregateComparison = "unknown", "unknown"
		t.gap("swtele.non_adjacent_batches")
		return nil
	}
	r.CRCDelta = strconv.FormatUint(delta.crc, 10)
	r.InputErrorsDelta = strconv.FormatUint(delta.errors, 10)
	r.CounterAssessment, r.NextStep = "no_growth", "verify_service_separately"
	// CRC and input errors can count the same packet. Never sum them.
	if delta.crc > 0 || delta.errors > 0 {
		r.CounterAssessment, r.NextStep, t.status = "growth", "review_link_errors", "findings"
	}
	return nil
}

// Device uptime can be rounded down to whole minutes. Check its progression
// against the system probes, not the batch end times or the counter probes.
func sameBoot(before, after runtimeSample) bool {
	a, b := before.device, after.device
	first, last := a.System.Uptime, b.System.Uptime
	elapsed := b.SampleInterval(a, swtele.DimSystem)
	if !first.OK || !last.OK || elapsed <= 0 || last.V < first.V {
		return false
	}
	// The earlier counters can precede their own system probe. Both
	// uptime readings must cover the oldest command in the comparison.
	start := before.runtime.FirstObservedAt
	return first.V > a.CollectedAt(swtele.DimSystem).Sub(start) &&
		last.V > b.CollectedAt(swtele.DimSystem).Sub(start) &&
		(last.V-first.V-elapsed).Abs() < time.Minute
}

// A falling traffic counter or a changed interface-reset count can reveal
// a discontinuity even if both error counters have already caught up.
func otherCounterReset(a, b swtele.Counters, elapsed time.Duration) bool {
	if b.SinceClear.OK && (b.SinceClear.V <= elapsed || a.NeverCleared || a.SinceClear.OK && b.SinceClear.V < a.SinceClear.V) ||
		a.SinceClear.OK && b.NeverCleared {
		return true
	}
	return swtele.CounterDelta(a.In.Packets, b.In.Packets, elapsed).Reset ||
		swtele.CounterDelta(a.In.Octets, b.In.Octets, elapsed).Reset ||
		swtele.CounterDelta(a.Out.Packets, b.Out.Packets, elapsed).Reset ||
		swtele.CounterDelta(a.Out.Octets, b.Out.Octets, elapsed).Reset ||
		a.Resets.OK && b.Resets.OK && a.Resets.V != b.Resets.V
}

type uplinkPeer struct {
	name, chassis, port string
	mac                 swtele.MAC
	address             netip.Addr
}

func (s runtimeSample) peer() (uplinkPeer, bool) {
	var peer uplinkPeer
	for i := range s.device.Neighbors {
		n := &s.device.Neighbors[i]
		if swtele.InterfaceKey(n.LocalPort) != s.port.Key() {
			continue
		}
		if peer.port != "" || n.Port == "" {
			return uplinkPeer{}, false
		}
		peer = uplinkPeer{
			name: swtele.HostnameKey(n.System), chassis: strings.ToLower(n.ChassisID),
			port: swtele.InterfaceKey(n.Port), mac: n.ChassisMAC, address: n.MgmtAddr.Unmap(),
		}
		if peer.port == "" {
			return uplinkPeer{}, false
		}
	}
	return peer, peer.port != "" && (peer.name != "" || peer.chassis != "" || !peer.mac.IsZero())
}

func compareUplinkPeers(before, after runtimeSample) string {
	a, aOK := before.peer()
	b, bOK := after.peer()
	switch {
	case !aOK || !bOK:
		return "unverified"
	case a != b:
		return "changed"
	default:
		return "same"
	}
}

type uplinkGroup struct {
	name, system string
	mode         swtele.AggMode
	members      map[string]swtele.AggMember
}

// An absent membership is meaningful only after a complete aggregate table
// has been verified. Compare a member set independently of line order.
func (s runtimeSample) group() (uplinkGroup, bool) {
	var group uplinkGroup
	for i := range s.device.Aggregates {
		g := &s.device.Aggregates[i]
		for _, m := range g.Members {
			if swtele.InterfaceKey(m.Port) != s.port.Key() {
				continue
			}
			if group.name != "" || !m.Selected || g.Name == "" {
				return uplinkGroup{}, false
			}
			group.name, group.mode, group.system = swtele.InterfaceKey(g.Name), g.Mode, g.SystemID
			group.members = make(map[string]swtele.AggMember, len(g.Members))
			for _, member := range g.Members {
				member.Port = swtele.InterfaceKey(member.Port)
				if _, duplicate := group.members[member.Port]; duplicate || member.Port == "" {
					return uplinkGroup{}, false
				}
				group.members[member.Port] = member
			}
		}
	}
	return group, s.port.Aggregate == "" || swtele.InterfaceKey(s.port.Aggregate) == group.name
}

func compareUplinkGroups(before, after runtimeSample) string {
	a, aOK := before.group()
	b, bOK := after.group()
	switch {
	case !aOK || !bOK:
		return "unverified"
	case a.name != b.name || a.system != b.system || a.mode != b.mode || !maps.Equal(a.members, b.members):
		return "changed"
	default:
		return "same"
	}
}
