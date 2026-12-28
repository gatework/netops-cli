package suite

import (
	"context"
	"slices"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator/replay"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/vendors"
)

// Keep the entire interval. A recent command cannot renew an older sample.
type portRuntime struct {
	runtimeWindow
	Admin swtele.State `json:"admin"`
	Oper  swtele.State `json:"oper"`
}

func runtimePhysical(d *swtele.Device, port string) (*swtele.Interface, string) {
	p := d.Interfaces.Get(port)
	if p == nil || !profiles.Interfaces().Equal(p.Name, port) {
		return nil, "interface_not_found"
	}
	if p.Kind != swtele.KindPhysical {
		return nil, "unsupported_interface_kind"
	}
	if (p.Admin != swtele.StateUp && p.Admin != swtele.StateDown) || (p.Oper != swtele.StateUp && p.Oper != swtele.StateDown) {
		return nil, "state_unavailable"
	}
	if p.Admin == swtele.StateDown && p.Oper == swtele.StateUp {
		return nil, "contradictory_state"
	}
	return p, ""
}

// Only the runtime projection goes on the wire. Device identity, neighbor
// names and partner identifiers are private and used for comparison only.
type runtimeSample struct {
	runtime *portRuntime
	device  *swtele.Device
	port    *swtele.Interface
	session string
}

// A command can attest more than one dimension. Require complete receipts
// for every dimension, then replay each contributing command exactly once.
func runtimeProbes(req replay.Request, dims ...evidence.Dimension) (commands []string, session, gap string) {
	seen := make(map[evidence.Dimension]bool, len(dims))
	probes := make(map[string]evidence.Dimension)
	for _, d := range req.Member.Receipt.Dimensions {
		if !slices.Contains(dims, d.Dimension) {
			continue
		}
		if seen[d.Dimension] || d.Identity != cache.IdentityMatched || d.Source != cache.SourceCollected ||
			!d.Status.Complete() || len(d.Commands) == 0 {
			return nil, "", string(d.Dimension) + "_incomplete"
		}
		seen[d.Dimension] = true
		for _, p := range d.Commands {
			if p.Source != cache.SourceCollected || p.Identity != cache.IdentityMatched || p.CollectionID == "" || p.Failure != "" {
				return nil, "", "independent_observation_required"
			}
			if session != "" && session != p.CollectionID {
				return nil, "", "mixed_session"
			}
			session = p.CollectionID
			if !vendors.ReplayCommand(req.Member.Device.Platform, p.Command, d.Dimension) {
				return nil, "", "unsupported_probe"
			}
			switch probes[p.Command] {
			case d.Dimension:
				return nil, "", "command_ambiguous"
			case "":
				commands = append(commands, p.Command)
			}
			probes[p.Command] = d.Dimension
		}
		if !d.ObservedAt.Equal(cache.SummarizeCommands(d.Dimension, d.Commands).ObservedAt) {
			return nil, "", "receipt_unverified"
		}
	}
	for _, dim := range dims {
		if !seen[dim] {
			return nil, "", string(dim) + "_unavailable"
		}
	}
	return commands, session, ""
}

// decodeRuntime replays only selected commands. Their other, unrelated
// dimensions may be partial. Leave port empty for device-level projections.
func decodeRuntime(ctx context.Context, req replay.Request, port string, dims ...evidence.Dimension) (runtimeSample, string, error) {
	var empty runtimeSample
	commands, session, gap := runtimeProbes(req, dims...)
	if gap != "" {
		if len(dims) == 1 && dims[0] == swtele.DimInterfaces && gap == "unsupported_probe" {
			gap = "unsupported_interface_probe"
		}
		return empty, gap, nil
	}
	raw, ids, gaps := req.Select(commands)
	if len(gaps) != 0 {
		return empty, gaps[0], nil
	}
	s := new(portRuntime)
	s.ObservationIDs = ids
	for _, out := range raw.Outputs {
		if out.RecordedAt.IsZero() {
			return empty, "time_unverified", nil
		}
		if s.FirstObservedAt.IsZero() || out.RecordedAt.Before(s.FirstObservedAt) {
			s.FirstObservedAt = out.RecordedAt
		}
		if out.RecordedAt.After(s.LastObservedAt) {
			s.LastObservedAt = out.RecordedAt
		}
	}
	usable := 0
	d, err := vendors.Decode(ctx, req.Member.Device, raw, vendors.Options{OnOutput: func(r vendors.OutputReport) {
		if r.Status.Usable() {
			usable++
		}
	}})
	if ctx.Err() != nil {
		return empty, "", ctx.Err()
	}
	if err != nil {
		return empty, "decode_failed", ctx.Err()
	}
	if usable != len(ids) || !d.Coverage.Complete(dims...) {
		if len(dims) == 1 {
			return empty, string(dims[0]) + "_incomplete", nil
		}
		return empty, "runtime_incomplete", nil
	}
	result := runtimeSample{runtime: s, device: d, session: session}
	if port != "" {
		p, gap := runtimePhysical(d, port)
		if gap != "" {
			return empty, gap, nil
		}
		s.Admin, s.Oper = p.Admin, p.Oper
		result.port = p
	}
	return result, "", nil
}
