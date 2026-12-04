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
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/inventory"
	"github.com/gatework/netops/operator"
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

type credentialLoader func() (map[string]string, error)

func (r Runtime) devices(ctx context.Context, s settings, credentials credentialLoader, o options) ([]device.Device, []target, error) {
	include, err := addressRanges(o.hosts)
	if err != nil {
		return nil, nil, errUsage
	}
	exclude, err := addressRanges(o.excludeHosts)
	if err != nil {
		return nil, nil, errUsage
	}
	if err := validatePatterns("name", o.nameMatch, o.names, o.excludeNames); err != nil {
		return nil, nil, err
	}
	if err := validatePatterns("model", o.modelMatch, o.models, o.excludeModels); err != nil {
		return nil, nil, err
	}
	inv, err := r.readInventory(ctx, s, credentials, o.acquire)
	if err != nil {
		return nil, nil, err
	}
	rows := []target{}
	selected := []device.Device{}
	counts := map[string]int{}
	limit := sampleLimit(o)
	allow := operator.DeviceAuthorization(ctx)
	for _, d := range inv.All() {
		if allow != nil && !allow("netops", d) {
			continue
		}
		d, matched, err := selectedDevice(ctx, o.selection, d, o.selectionSnapshot, o.fixed)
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
func validatePatterns(field, mode string, include, exclude []string) error {
	switch mode {
	case "contains", "prefix":
		return nil
	case "glob":
		for _, patterns := range [][]string{include, exclude} {
			for _, pattern := range patterns {
				if _, err := path.Match(strings.ToLower(pattern), ""); err != nil {
					return fmt.Errorf("%w: --%s-match glob 的匹配条件格式无效", ncli.ErrUsage, field)
				}
			}
		}
		return nil
	default:
		return fmt.Errorf("%w: --%s-match 支持 contains、prefix 或 glob", ncli.ErrUsage, field)
	}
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

func (s settings) netdiscoSource() (inventory.Netdisco, error) {
	if s.Netdisco.Source != inventory.NetdiscoPostgres && strings.TrimSpace(s.Netdisco.URL) == "" {
		return inventory.Netdisco{}, errMissingInventory
	}
	return inventory.Netdisco{Config: s.Netdisco, Classifier: vendors.Builtin()}, nil
}

func (r Runtime) validateSource(ctx context.Context, s settings) error {
	if r.Source != nil {
		return nil
	}
	if s.Inventory != "" {
		_, err := inventory.ReadFile(ctx, s.Inventory)
		return err
	}
	source, err := s.netdiscoSource()
	if err != nil {
		return err
	}
	return source.Validate()
}

func (r Runtime) readInventory(ctx context.Context, s settings, credentials credentialLoader, acquire bool) (*device.Inventory, error) {
	source := r.Source
	if source == nil {
		if s.Inventory != "" {
			return inventory.ReadFile(ctx, s.Inventory)
		}
		n, err := s.netdiscoSource()
		if err != nil {
			return nil, err
		}
		env, err := credentials()
		if err != nil {
			return nil, err
		}
		n.Credentials = inventory.NetdiscoCredentials{
			Username: env["ND_USERNAME"], Password: secret.New(env["ND_PASSWORD"]), APIKey: secret.New(env["ND_API_KEY"]),
			DBHost: env["ND_DB_HOST"], DBName: env["ND_DB_NAME"], DBUser: env["ND_DB_USER"], DBPassword: secret.New(env["ND_DB_PASS"]),
		}
		source = n
	}
	inv, reports, rejected, err := inventory.Load(ctx, source)
	if err != nil {
		return nil, err
	}
	if acquire && slices.ContainsFunc(reports, func(rep inventory.Report) bool { return rep.Stale }) {
		return nil, errStaleInventory
	}
	if len(rejected.Rejected) > 0 {
		return nil, inventory.ErrInvalid
	}
	return inv, nil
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
