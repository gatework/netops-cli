package suite

import (
	"context"
	"errors"
	"io/fs"
	"time"

	policy "github.com/gatework/baseline/operator"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	store "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/ledger"
	"github.com/gatework/swtele/vendors"
)

// All joins read one authorized environment at one evaluation time. No
// collector or configuration writer is reachable from this path.
type inspectionScope struct {
	layout                bootstrap.Env
	name, path, deviceKey string
	timing                diagnosisTiming
	observationTTL        time.Duration
}

func openInspection(ctx context.Context, args input) (inspectionScope, error) {
	var s inspectionScope
	if err := ctx.Err(); err != nil {
		return s, err
	}
	if operator.DeviceAuthorization(ctx) != nil {
		return s, operator.ErrDenied
	}
	layout, name, path, profile, err := databaseProfile(ctx, property(args, "environment"))
	if err != nil {
		return s, err
	}
	ttl := bootstrap.DefaultRuntimeTTL
	if profile != nil && profile.RuntimeTTL > 0 {
		ttl = profile.RuntimeTTL
	}
	return inspectionScope{layout: layout, name: name, path: path, observationTTL: ttl,
		deviceKey: property(args, "device_key"), timing: newDiagnosisTiming(profile, false)}, nil
}

// Pair checks assess the selected observations at one instant, even when
// pinned. Interfaces and NTP use the regular runtime window. Access sessions
// keep the short endpoint window and configuration keeps its own age bound.
func (s inspectionScope) pairTiming(dim evidence.Dimension) diagnosisTiming {
	timing := s.timing
	switch dim {
	case swtele.DimInterfaces, swtele.DimNTP:
		timing.runtimeTTL = s.observationTTL
	}
	return timing
}

func (s inspectionScope) member(ctx context.Context, module, id string) (replay.Request, string, error) {
	ref := store.CollectionRef{Environment: s.name, Module: module, ID: id}
	m, err := store.PinnedMember(ctx, s.path, ref, s.deviceKey)
	var req replay.Request
	switch {
	case errors.Is(err, store.ErrUnattestedCommand):
		return req, "receipt_unverified", nil
	case errors.Is(err, store.ErrReplayUnavailable) || errors.Is(err, fs.ErrNotExist):
		return req, "member_unavailable", nil
	case err != nil:
		return req, "", err
	}
	req = replay.Request{Ref: ref, DeviceKey: s.deviceKey, Member: m.Member}
	return req, inspectionMemberGap(req), nil
}

func inspectionMemberGap(req replay.Request) string {
	m := req.Member
	receipt := m.Receipt
	if receipt.DeviceKey() != req.DeviceKey || receipt.Identity != cache.IdentityMatched || receipt.IdentityConflict() {
		return "identity_unverified"
	}
	if !receipt.Stored || receipt.Failure != "" || receipt.CloseFailure != "" || receipt.StorageFailure != "" {
		return "member_incomplete"
	}
	if receipt.Source != cache.SourceCollected {
		return "independent_observation_required"
	}
	if req.Ref.Module == "baseline" {
		if len(receipt.Dimensions) != 1 || len(receipt.Dimensions[0].Commands) != 1 {
			return "receipt_unverified"
		}
		p := receipt.Dimensions[0].Commands[0]
		if p.Identity != cache.IdentityMatched || p.CollectionID == "" {
			return "identity_unverified"
		}
	} else {
		dev := m.Device
		if swtele.ObservationKey(dev) != req.DeviceKey || ledger.CaptureConflict(m.Capture) {
			return "identity_unverified"
		}
		if vendors.DriverPlatform(dev.Platform) == "" {
			return "unsupported_platform"
		}
	}
	return ""
}

// Resolve an opaque object only inside the fixed configuration member.
// Older Baseline releases accept explicit port names only. Advertise the
// additional selector only when the linked provider supports this lookup.
type portResolver interface {
	ResolvePort(ctx context.Context, req replay.Request) (string, string, error)
}

func resolveObject(key string) (portResolver, bool) {
	resolver, ok := any(policy.InterfaceObservation{ObjectKey: key}).(portResolver)
	return resolver, ok
}

type portPin struct {
	module, id string
	dim        evidence.Dimension
	at         time.Time
}

// Either provider can invalidate observations, even for a runtime-only join.
func (s inspectionScope) checkBoundaries(ctx context.Context, sources []portPin, t *taskResult) error {
	layout := s.layout
	for _, owner := range []string{"baseline", "swtele"} {
		layout.App = owner
		boundaries, err := store.ReadBoundaries(ctx, layout.ChangeRoot(s.name))
		if err != nil {
			return err
		}
		for _, source := range sources {
			if source.at.IsZero() {
				continue
			}
			if reason := boundaries.Reason(s.deviceKey, source.at); reason != "" {
				t.gapAt(source.module+"."+reason, source.id, s.deviceKey)
			}
		}
	}
	return ctx.Err()
}

type batchPair struct {
	Environment     string `json:"environment"`
	DeviceKey       string `json:"device_key"`
	Selection       string `json:"selection"`
	ConfigurationID string `json:"configuration_id,omitempty"`
	RuntimeID       string `json:"runtime_id,omitempty"`
}

// An inspector returns the full observation interval, including its oldest
// command. The latest command must never refresh the TTL of an older one.
type inspector func(context.Context, replay.Request, string, *taskResult) (first, last time.Time, gap string, err error)

func (r *batchPair) read(ctx context.Context, args input, dim evidence.Dimension, t *taskResult, inspect inspector) error {
	s, err := openInspection(ctx, args)
	if err != nil {
		return err
	}
	ctx = store.WithPrivateEnvironment(ctx, s.name)
	timing := s.pairTiming(dim)
	*r = batchPair{Environment: s.name, DeviceKey: s.deviceKey, Selection: "pinned", ConfigurationID: property(args, "configuration_id"), RuntimeID: property(args, "runtime_id")}
	sources := []portPin{{module: "baseline", id: r.ConfigurationID, dim: "configuration"}, {module: "swtele", id: r.RuntimeID, dim: dim}}
	if args["current"] == true {
		r.Selection = "current"
		if err := r.selectCurrent(ctx, s.path, sources, t); err != nil {
			return err
		}
	}
	target := inspectionTarget{port: property(args, "port"), object: property(args, "object_key"), dim: dim, inspect: inspect}
	var end time.Time
	for i, source := range sources {
		// A failed lookup must never fall through to a provider-wide
		// runtime read with an empty port selector.
		if i > 0 && target.object != "" && sources[0].at.IsZero() {
			break
		}
		if source.id == "" {
			continue
		}
		req, gap, err := s.member(ctx, source.module, source.id)
		if errors.Is(err, store.ErrGenerationChanged) && r.Selection == "current" {
			t.gapAt(source.module+".selection_changed", source.id, s.deviceKey)
			continue
		}
		if err != nil {
			return err
		}
		var first, last time.Time
		if gap == "" {
			first, last, gap, err = target.read(ctx, req, i == 0, t)
			if err != nil {
				return err
			}
		}
		switch {
		case gap != "":
			t.gapAt(source.module+"."+gap, source.id, s.deviceKey)
		case first.IsZero() || last.Before(first) || last.After(timing.asOf):
			t.gapAt(source.module+".time_unverified", source.id, s.deviceKey)
		case timing.stale(source.module, first):
			t.gapAt(source.module+".stale_evidence", source.id, s.deviceKey)
		default:
			sources[i].at = first
			end = last
		}
	}
	return r.validatePair(ctx, s, t, sources, end, target.object != "")
}

func (r *batchPair) validatePair(ctx context.Context, s inspectionScope, t *taskResult, sources []portPin, end time.Time, byObject bool) error {
	if r.Selection == "current" && len(t.issues) == 0 {
		if err := r.confirmCurrent(ctx, s.path, sources, t); err != nil {
			return err
		}
	}
	if err := s.checkBoundaries(ctx, sources, t); err != nil {
		return err
	}
	// A runtime check linked to a configuration object may not use
	// observations predating that configuration.
	if len(t.issues) == 0 && (!contemporaneous(sources[0].at, sources[1].at, end) ||
		byObject && sources[1].at.Before(sources[0].at)) {
		t.gap("observation_time_skew")
	}
	return ctx.Err()
}

// A runtime query may use a port name resolved only from the pinned
// configuration for this device. Failed resolution must not widen the query.
type inspectionTarget struct {
	port, object string
	dim          evidence.Dimension
	inspect      inspector
}

func (p *inspectionTarget) read(ctx context.Context, req replay.Request, configuration bool, t *taskResult) (time.Time, time.Time, string, error) {
	if configuration && p.object != "" {
		resolver, ok := resolveObject(p.object)
		if !ok {
			return time.Time{}, time.Time{}, "", operator.ErrArguments
		}
		port, gap, err := resolver.ResolvePort(ctx, req)
		if gap != "" || err != nil {
			return time.Time{}, time.Time{}, gap, err
		}
		if port == "" {
			return time.Time{}, time.Time{}, "object_unavailable", nil
		}
		p.port = port
	}
	req.Table = string(p.dim)
	return p.inspect(ctx, req, p.port, t)
}

// runtimeWindow is the public provenance of a projection. Commands and raw
// responses stay in the private evidence store.
type runtimeWindow struct {
	FirstObservedAt time.Time `json:"first_observed_at"`
	LastObservedAt  time.Time `json:"last_observed_at"`
	ObservationIDs  []string  `json:"observation_ids"`
}

func (s portRuntime) window(t *taskResult) runtimeWindow {
	for _, id := range s.ObservationIDs {
		t.addEvidence(id)
	}
	return s.runtimeWindow
}
