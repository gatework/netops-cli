package netops

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"path/filepath"
	"slices"
	"time"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/snapshot"
)

type topologyObservation struct {
	topologyResult
	Device device.Device `json:"device"`
}

// Portable captures may name a device only in the verified command's CLI prompt.
func selectedDevice(ctx context.Context, sel device.Selector, d device.Device, root string, fixed *snapshot.Set) (device.Device, bool, error) {
	if sel.Empty() {
		return d, true, nil
	}
	if !sel.MayMatchKnown(d) {
		return d, false, nil
	}
	if root == "" && fixed == nil {
		return d, sel.Match(d), nil
	}
	var prompt string
	if fixed != nil {
		c, err := fixed.ReadCommands(ctx, d.Mgmt, func(string) bool { return false })
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return d, false, err
		}
		if err == nil && matchesCapture(c, d) {
			prompt = c.Prompt
		}
	} else {
		var err error
		prompt, err = snapshot.ReadPrompt(ctx, root, d)
		if err != nil {
			// An inventory match still enters analysis, which reports a
			// damaged command against this device. Never trust its alias.
			return d, sel.Match(d), ctx.Err()
		}
	}
	alias := capture.PromptHostname(prompt)
	if d.Name == "" && fixed == nil {
		d.Name = alias
	}
	return d, sel.MatchNames(d, alias), nil
}

// Runtime stores and imported sets both require a view-bound identity.
func matchesCapture(c capture.Capture, d device.Device) bool {
	return c.Host.Unmap() == d.Mgmt.Unmap() && c.DeviceKey == cache.DeviceKey(d, d.Labels["view"])
}

func topologyCommands(d device.Device, dim evidence.Dimension) []string {
	if dim == "neighbors" {
		p, ok := profiles.Neighbor(d.Platform)
		if !ok {
			return nil
		}
		return []string{p.Command}
	}
	p, err := profiles.Description(d.Platform)
	if err != nil {
		return nil
	}
	return []string{p.Config}
}

func (r Runtime) topologySnapshot() string {
	if r.profile != nil {
		return r.profile.CacheDir
	}
	return filepath.Join(r.latest(), "runtime")
}

// Only standalone replays can recover an inventory from private receipts.
// An environment always requires its configured inventory.
func (r Runtime) snapshotInventory(ctx context.Context) (inventory.Static, error) {
	inv, err := snapshot.Discover(ctx, r.topologySnapshot())
	if err != nil {
		return inventory.Static{}, err
	}
	return inventory.Static{Records: inv.All()}, nil
}

func (r Runtime) topologyEvidence(ctx context.Context, action string, ds []device.Device, d ops.Dialer, s settings, o options, result *runResult) (map[netip.Addr]capture.Capture, error) {
	dims := []evidence.Dimension{"neighbors", "configuration"}
	if action == "discover" {
		dims = []evidence.Dimension{"neighbors"}
	}
	probes := ops.ProbeCommands(topologyCommands)
	chosen := map[netip.Addr]capture.Capture{}
	if !o.acquire {
		return r.storedTopologyEvidence(ctx, ds, s, o, dims, result)
	}
	snaps, err := r.runtimeStore(ds)
	if err != nil {
		return nil, err
	}
	policy := cache.Policy{Mode: cache.ModeLive, DefaultTTL: time.Hour}
	if o.maxAge > 0 {
		policy.Mode, policy.DefaultTTL = cache.ModeAuto, o.maxAge
	}
	req := ops.RefreshRequest{Devices: ds, Probes: probes, Dimensions: dims, Dialer: d, Snapshots: snaps, RequireIdentity: true, Policy: policy, Workers: s.Parallel, Timeout: s.Timeout, Now: r.Now}
	req.Eligible = func(ctx context.Context, dev device.Device, c capture.Capture) (map[evidence.Dimension]bool, error) {
		_, err := neighborsFrom(ctx, c, dev.Platform)
		eligible := map[evidence.Dimension]bool{"neighbors": err == nil}
		if action == "plan" {
			_, err := topologyModel(ctx, dev, c)
			eligible["configuration"] = err == nil
		}
		return eligible, ctx.Err()
	}
	ref, err := r.collectRuntime(ctx, req, "采集拓扑证据")
	result.Receipts, result.Freshness = ref.Receipts, ref.Freshness
	for _, c := range ref.Captures {
		chosen[c.Host] = c
	}
	return chosen, err
}

func (r Runtime) storedTopologyEvidence(ctx context.Context, ds []device.Device, s settings, o options, dims []evidence.Dimension, result *runResult) (map[netip.Addr]capture.Capture, error) {
	chosen := make(map[netip.Addr]capture.Capture, len(ds))
	probes := ops.ProbeCommands(topologyCommands)
	var fleet *snapshot.Fleet
	if o.fixed == nil {
		inv, report := device.New(ds)
		if len(report.Rejected) > 0 {
			return nil, failure.New(failure.CodeInvalid, "topology: runtime inventory")
		}
		fleet = snapshot.NewFleet(r.topologySnapshot(), inv)
	}
	for _, dev := range ds {
		commands := ops.Commands(probes, dev, dims)
		c, err := readTopologyCapture(ctx, dev, commands, o.fixed, fleet)
		if ctx.Err() != nil {
			return chosen, ctx.Err()
		}
		if err != nil {
			c = capture.Capture{}
			code := failure.CodeStorage
			if errors.Is(err, fs.ErrNotExist) {
				code = failure.CodeIncomplete
			}
			err = failure.Wrap(code, "topology: read snapshot", err)
		} else if !matchesCapture(c, dev) {
			c = capture.Capture{}
			err = failure.New(failure.CodeIncomplete, "topology: snapshot identity mismatch")
		}
		source := cache.SourceStored
		if c.Empty() {
			source = cache.SourceUnavailable
		}
		receipt := ops.Receipt(dev, probes, dims, c, source, err)
		receipt.Stored = !c.Empty()
		result.Receipts = append(result.Receipts, receipt)
		entry := cache.Entry{Device: dev, Recorded: map[evidence.Dimension]time.Time{}}
		for _, dim := range receipt.Dimensions {
			if dim.Status.Complete() {
				entry.Recorded[dim.Dimension] = dim.ObservedAt
			}
		}
		policy := cache.Policy{Mode: cache.ModeOffline, DefaultTTL: time.Hour}
		if s.profile != nil {
			policy.DefaultTTL = s.profile.RuntimeTTL
		}
		fresh := policy.Fresh(r.Now(), entry, dims, cache.Decision{Skip: cache.SkipOffline}, false)
		fresh.Receipt, fresh.Failure = &receipt, receiptFailure(receipt)
		result.Freshness = append(result.Freshness, fresh)
		chosen[dev.Mgmt] = c
	}

	return chosen, nil
}

func readTopologyCapture(ctx context.Context, dev device.Device, commands []string, fixed *snapshot.Set, fleet *snapshot.Fleet) (capture.Capture, error) {
	keep := func(cmd string) bool { return slices.Contains(commands, cmd) }
	if fixed != nil {
		return fixed.ReadCommands(ctx, dev.Mgmt, keep)
	}
	if err := fleet.ValidateDevice(dev); err != nil {
		return capture.Capture{}, err
	}
	c, ok, err := fleet.LoadCommands(ctx, dev.Mgmt, commands)
	if !ok && err == nil {
		err = fs.ErrNotExist
	}
	return c, err
}
