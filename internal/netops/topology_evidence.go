package netops

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/describe"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/inventory"
	"github.com/gatework/netops/neighbor"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store/snapshot"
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
	var c capture.Capture
	var err error
	if fixed != nil {
		c, err = fixed.ReadCommands(ctx, d.Mgmt, func(string) bool { return false })
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return d, false, err
		}
	} else {
		first := true
		c, err = snapshot.ReadDirSome(ctx, filepath.Join(root, d.Mgmt.String()), func(string) bool { keep := first; first = false; return keep })
	}
	if err != nil {
		// A matching recorded identity still enters analysis, where missing or
		// damaged command evidence is reported against that host.
		return d, sel.Match(d), ctx.Err()
	}
	if !matchesCapture(c, d) {
		return d, sel.Match(d), nil
	}
	alias := capture.PromptHostname(c.Prompt)
	if d.Name == "" && fixed == nil {
		d.Name = alias
	}
	return d, sel.MatchNames(d, alias), nil
}

// Portable legacy captures have no identity key.
func matchesCapture(c capture.Capture, d device.Device) bool {
	return c.DeviceKey == "" || c.DeviceKey == cache.DeviceKey(d, d.Labels["view"])
}

func topologyCommands(d device.Device, dim evidence.Dimension) []string {
	if dim == "neighbors" {
		p, ok := neighbor.Lookup(d.Platform)
		if !ok {
			return nil
		}
		return []string{p.Command}
	}
	p, err := describe.Lookup(d.Platform)
	if err != nil {
		return nil
	}
	return []string{p.Config}
}

func (r Runtime) topologySnapshot() string {
	return filepath.Join(r.latest(), "runtime")
}

// Replays can recover device identity from the batch report or the local
// acquisition receipts when the original inventory is unavailable.
func (r Runtime) snapshotInventory(ctx context.Context) (inventory.Static, error) {
	root := r.topologySnapshot()
	var source inventory.Static
	targets, err := batchTargets(ctx, root)
	if err == nil {
		for _, row := range targets {
			if row.Status != "filtered" && row.Status != "sample_limit" {
				source.Records = append(source.Records, row.Device)
			}
		}
		return source, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return source, err
	}
	if _, err := os.Stat(root); errors.Is(err, fs.ErrNotExist) {
		return source, nil
	} else if err != nil {
		return source, err
	}
	return managedSnapshotInventory(ctx, root)
}

// The managed store also knows about devices that failed before producing a command file.
func managedSnapshotInventory(ctx context.Context, root string) (inventory.Static, error) {
	var source inventory.Static
	snap, err := snapshot.Open(root)
	if err != nil {
		return source, err
	}
	hosts, err := snap.StatusHosts()
	if err != nil {
		return source, err
	}
	for _, addr := range hosts {
		st, _, err := snap.Status(ctx, addr)
		if err != nil {
			return source, err
		}
		d := device.Device{Mgmt: addr}
		if st.Receipt != nil {
			d = st.Receipt.Device
		}
		source.Records = append(source.Records, d)
	}
	return source, ctx.Err()
}

func (r Runtime) topologyEvidence(ctx context.Context, action string, ds []device.Device, d ops.Dialer, s settings, o options, result *runResult) (map[netip.Addr]capture.Capture, error) {
	dims := []evidence.Dimension{"neighbors", "configuration"}
	if action == "discover" {
		dims = []evidence.Dimension{"neighbors"}
	}
	probes := ops.ProbeCommands(topologyCommands)
	chosen := map[netip.Addr]capture.Capture{}
	if !o.acquire && !o.auto {
		return r.storedTopologyEvidence(ctx, ds, s, o, dims, result)
	}
	snaps, err := r.runtimeStore(ds)
	if err != nil {
		return nil, err
	}
	policy := cache.Policy{Mode: cache.ModeLive, DefaultTTL: time.Hour}
	if o.auto {
		policy.Mode, policy.DefaultTTL = cache.ModeAuto, s.profile.RuntimeTTL
	}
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
	root := r.topologySnapshot()
	var fleet *snapshot.Fleet
	if o.fixed == nil && s.profile != nil {
		inv, _ := device.New(ds)
		fleet = snapshot.NewFleet(s.profile.CacheDir, inv)
	}
	for _, dev := range ds {
		commands := ops.Commands(probes, dev, dims)
		c, err := readTopologyCapture(ctx, root, dev, commands, o.fixed, fleet)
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

func readTopologyCapture(ctx context.Context, root string, dev device.Device, commands []string, fixed *snapshot.Set, fleet *snapshot.Fleet) (capture.Capture, error) {
	keep := func(cmd string) bool { return slices.Contains(commands, cmd) }
	if fixed != nil {
		return fixed.ReadCommands(ctx, dev.Mgmt, keep)
	}
	if fleet != nil {
		c, ok, err := fleet.LoadCommands(ctx, dev.Mgmt, commands)
		if !ok && err == nil {
			err = fs.ErrNotExist
		}
		return c, err
	}
	return snapshot.ReadDirSome(ctx, filepath.Join(root, dev.Mgmt.String()), keep)
}
