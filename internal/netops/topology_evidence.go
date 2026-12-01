package netops

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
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
func selectedDevice(ctx context.Context, sel device.Selector, d device.Device, root string) (device.Device, bool, error) {
	if sel.Empty() {
		return d, true, nil
	}
	if !sel.MayMatchKnown(d) {
		return d, false, nil
	}
	if root == "" {
		return d, sel.Match(d), nil
	}
	first := true
	c, err := snapshot.ReadDirSome(ctx, filepath.Join(root, d.Mgmt.String()), func(string) bool {
		if !first {
			return false
		}
		first = false
		return true
	})
	if err != nil {
		// A matching recorded identity still enters analysis, where missing or
		// damaged command evidence is reported against that host.
		return d, sel.Match(d), ctx.Err()
	}
	if !matchesCapture(c, d) {
		return d, sel.Match(d), nil
	}
	alias := capture.PromptHostname(c.Prompt)
	if d.Name == "" {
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

func (r Runtime) topologySnapshot(path string) string {
	if path != "" {
		return path
	}
	return filepath.Join(r.latest(), "runtime")
}

// Replays can recover device identity from the batch report or the local
// acquisition receipts when the original inventory is unavailable.
func (r Runtime) snapshotInventory(ctx context.Context, o options) (inventory.Static, error) {
	root := r.topologySnapshot(o.snapshot)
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
	dirs, err := snapshot.List(root)
	if errors.Is(err, fs.ErrNotExist) {
		return source, nil
	}
	if err != nil {
		return source, err
	}
	if o.snapshot == "" {
		return managedSnapshotInventory(ctx, root)
	}
	// A portable raw command directory may carry only addresses. The
	// operator may supply the parser platform for this explicit replay.
	for _, dir := range dirs {
		addr, err := netip.ParseAddr(filepath.Base(dir))
		if err != nil {
			return source, err
		}
		if !o.selection.MayMatchAddress(addr) {
			continue
		}
		d := device.Device{Mgmt: addr}
		st, _, err := snapshot.ReadStatus(ctx, root, addr)
		if err != nil {
			return source, err
		}
		if st.Receipt != nil && st.Receipt.Device.Mgmt == addr {
			d = st.Receipt.Device
		}
		if d.Platform == "" && len(o.platforms) == 1 {
			d.Platform = o.platforms[0]
		}
		source.Records = append(source.Records, d)
	}
	return source, ctx.Err()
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
	if !o.acquire {
		root := r.topologySnapshot(o.snapshot)
		for _, dev := range ds {
			commands := ops.Commands(probes, dev, dims)
			c, err := snapshot.ReadDirSome(ctx, filepath.Join(root, dev.Mgmt.String()), func(cmd string) bool { return slices.Contains(commands, cmd) })
			if ctx.Err() != nil {
				return chosen, ctx.Err()
			}
			if err != nil {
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
			chosen[dev.Mgmt] = c
		}
		return chosen, nil
	}
	path, err := r.collectionPath("runtime", "snapshots")
	if err != nil {
		return nil, err
	}
	snaps, err := snapshot.Open(path)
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
			_, err := topologyModel(ctx, dev, nil, c, false)
			eligible["configuration"] = err == nil
		}
		return eligible, ctx.Err()
	}
	ref, err := r.collectRuntime(ctx, req, "采集拓扑证据")
	result.Receipts = ref.Receipts
	for _, c := range ref.Captures {
		chosen[c.Host] = c
	}
	return chosen, err
}
