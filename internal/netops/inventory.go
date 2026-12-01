package netops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"go4.org/netipx"

	"github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/inventory"
	"github.com/gatework/netops/secret"
	"github.com/gatework/netops/store/disk"
)

var errStaleInventory = errors.New("本次设备清单采集失败，只可读取此前保存的清单")

var errMissingInventory = errors.New("未配置设备清单。请在 netops.yml 设置 inventory 或 netdisco.url，也可使用 --inventory 或 ND_URL")

type target struct {
	Device device.Device `json:"device"`
	Status string        `json:"status"`
	Reason string        `json:"reason,omitempty"`
}

func batchTargets(ctx context.Context, root string) ([]target, error) {
	body, _, err := disk.ReadFile(ctx, filepath.Join(root, "report.json"), 64<<20)
	if err != nil {
		return nil, err
	}
	var report struct{ Result struct{ Targets []target } }
	if err := json.Unmarshal(body, &report); err != nil {
		return nil, err
	}
	return report.Result.Targets, nil
}

func (r Runtime) devices(ctx context.Context, s settings, env map[string]string, o options) ([]device.Device, []target, error) {
	source, err := r.source(ctx, s, env, o)
	if err != nil {
		return nil, nil, err
	}
	inv, reports, rejected, err := inventory.Load(ctx, source)
	if err != nil {
		return nil, nil, err
	}
	if o.acquire && slices.ContainsFunc(reports, func(rep inventory.Report) bool { return rep.Stale }) {
		return nil, nil, errStaleInventory
	}
	if len(rejected.Rejected) > 0 {
		return nil, nil, fmt.Errorf("%w: invalid inventory records", errUsage)
	}
	include, err := addressRanges(o.hosts)
	if err != nil {
		return nil, nil, errUsage
	}
	exclude, err := addressRanges(o.excludeHosts)
	if err != nil {
		return nil, nil, errUsage
	}
	for _, mode := range []string{o.nameMatch, o.modelMatch} {
		if mode != "contains" && mode != "prefix" && mode != "glob" {
			return nil, nil, errUsage
		}
	}
	rows := []target{}
	selected := []device.Device{}
	counts := map[string]int{}
	limit := sampleLimit(o)
	for _, d := range inv.All() {
		d, matched, err := selectedDevice(ctx, o.selection, d, o.selectionSnapshot)
		if err != nil {
			return nil, nil, err
		}
		row := target{Device: d, Status: "ready"}
		switch {
		case !matched || !addresses(d.Mgmt, include, true) || addresses(d.Mgmt, exclude, false):
			row.Status = "filtered"
		case !texts(d.Name, o.names, o.excludeNames, o.nameMatch) || !texts(d.Model, o.models, o.excludeModels, o.modelMatch) || !texts(d.Vendor, o.vendors, o.excludeVendors, "exact"):
			row.Status = "filtered"
		case len(o.platforms) > 0 && !slices.Contains(o.platforms, d.Platform):
			row.Status = "filtered"
		case limit > 0 && counts[d.Platform] >= limit:
			row.Status = "sample_limit"
		default:
			counts[d.Platform]++
			selected = append(selected, d)
		}
		rows = append(rows, row)
	}
	return selected, rows, nil
}
func addressRanges(values []string) ([]netipx.IPRange, error) {
	var ranges []netipx.IPRange
	for _, value := range values {
		if from, to, ok := strings.Cut(value, "-"); ok && strings.Contains(from, ":") != strings.Contains(to, ":") {
			return nil, errUsage
		}
		span, err := device.ParseAddressRange(value)
		if err != nil {
			return nil, err
		}
		ranges = append(ranges, span)
	}
	return ranges, nil
}
func addresses(a netip.Addr, ranges []netipx.IPRange, empty bool) bool {
	if len(ranges) == 0 {
		return empty
	}
	return slices.ContainsFunc(ranges, func(r netipx.IPRange) bool { return r.Contains(a.Unmap()) })
}
func texts(value string, include, exclude []string, mode string) bool {
	matches := func(list []string) bool {
		for _, v := range list {
			a, b := strings.ToLower(value), strings.ToLower(v)
			switch mode {
			case "exact":
				if a == b {
					return true
				}
			case "prefix":
				if strings.HasPrefix(a, b) {
					return true
				}
			case "glob":
				if ok, _ := path.Match(b, a); ok {
					return true
				}
			default:
				if strings.Contains(a, b) {
					return true
				}
			}
		}
		return false
	}
	return (len(include) == 0 || matches(include)) && !matches(exclude)
}

func (r Runtime) source(ctx context.Context, s settings, env map[string]string, o options) (inventory.Source, error) {
	source := r.Source
	if source == nil {
		if o.inventory != "" {
			s.Inventory = bootstrap.ResolvePath(o.inventory, ".", r.Home)
		}
		if s.Inventory != "" {
			body, _, err := bootstrap.ReadFile(ctx, s.Inventory, false)
			if err != nil {
				return nil, err
			}
			ds, err := inventory.DecodeFile(body)
			if err != nil {
				return nil, err
			}
			source = inventory.Static{Records: ds}
		} else {
			if s.Netdisco.Source != inventory.NetdiscoPostgres && strings.TrimSpace(s.Netdisco.URL) == "" {
				return nil, errMissingInventory
			}
			if err := s.Netdisco.Validate(); err != nil {
				return nil, err
			}
			source = inventory.Netdisco{Config: s.Netdisco, Classifier: vendors.Builtin(), Credentials: inventory.NetdiscoCredentials{Username: env["ND_USERNAME"], Password: secret.New(env["ND_PASSWORD"]), APIKey: secret.New(env["ND_API_KEY"]), DBHost: env["ND_DB_HOST"], DBName: env["ND_DB_NAME"], DBUser: env["ND_DB_USER"], DBPassword: secret.New(env["ND_DB_PASS"])}}
		}
	}

	return source, nil
}

func sampleLimit(o options) int {
	if o.all {
		return 0
	}
	if o.sample >= 0 {
		return o.sample
	}
	if o.method == "tftp" {
		return 5
	}
	return 0
}
