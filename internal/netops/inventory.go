package netops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gatework/net-connector/vendors"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/secret"
	"github.com/gatework/netops/v2/set/ipset"
	"github.com/gatework/netops/v2/store/disk"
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

type inventoryUse uint8

const (
	currentTargets inventoryUse = iota // covers any operation that may open a session
	historyOnly
	changeTargets
)

func (r Runtime) devices(ctx context.Context, s settings, credentials credentialLoader, o options, purpose inventoryUse) ([]device.Device, []target, error) {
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
	inv, err := r.inventoryWithReports(ctx, s, credentials, purpose, o.reports)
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

func addressRanges(values []string) (ipset.Set, error) {
	// Reject mixed written families before management address unmapping.
	for _, value := range values {
		if from, to, ok := strings.Cut(value, "-"); ok && strings.Contains(from, ":") != strings.Contains(to, ":") {
			return ipset.Set{}, errUsage
		}
	}
	return device.ParseAddressSet(values)
}

func addresses(a netip.Addr, hosts ipset.Set, empty bool) bool {
	if hosts.IsEmpty() {
		return empty
	}
	return hosts.Contains(a.Unmap())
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
	return inventory.Netdisco{Config: s.Netdisco, Environment: s.Environment, Classifier: vendors.Builtin()}, nil
}

// Report a missing managed inventory with the same recovery action as
// doctor. An explicit alternative or injected source keeps its own error.
func (s settings) readInventoryFile(ctx context.Context) (*device.Inventory, error) {
	inv, err := inventory.ReadFile(ctx, s.Inventory)
	if errors.Is(err, fs.ErrNotExist) && s.profile != nil && s.profile.Paths.Dir != "" && s.profile.Inventory == s.Inventory {
		if check := s.profile.CheckInventory(); check != nil {
			return nil, check
		}
	}
	return inv, err
}

func (r Runtime) validateSource(ctx context.Context, s settings) error {
	if r.Source != nil {
		return nil
	}
	if s.Inventory != "" {
		_, err := s.readInventoryFile(ctx)
		return err
	}
	source, err := s.netdiscoSource()
	if err != nil {
		return err
	}
	return source.Validate()
}

func (r Runtime) readInventory(ctx context.Context, s settings, credentials credentialLoader, purpose inventoryUse) (*device.Inventory, error) {
	return r.inventoryWithReports(ctx, s, credentials, purpose, nil)
}

// Only expose cache provenance. Source paths, upstream row counts and
// error text could disclose other devices or credentials to scoped callers.
type inventoryStatus struct {
	Status        inventory.CacheStatus `json:"status"`
	FetchedAt     time.Time             `json:"fetched_at,omitzero"`
	RefreshFailed bool                  `json:"refresh_failed,omitempty"`
	WriteFailed   bool                  `json:"write_failed,omitempty"`
}

func (r Runtime) inventoryWithReports(ctx context.Context, s settings, credentials credentialLoader, purpose inventoryUse, dest *[]inventoryStatus) (*device.Inventory, error) {
	source := r.Source
	if source == nil {
		if s.Inventory != "" {
			return s.readInventoryFile(ctx)
		}
		n, err := s.netdiscoSource()
		if err != nil {
			return nil, err
		}
		if purpose != historyOnly {
			n.Config.FallbackMaxAge = 0
		}
		n.LoadCredentials = func(context.Context) (inventory.NetdiscoCredentials, error) {
			env, err := credentials()
			if err != nil {
				return inventory.NetdiscoCredentials{}, err
			}
			return inventory.NetdiscoCredentials{
				Username: env["ND_USERNAME"], Password: secret.New(env["ND_PASSWORD"]), APIKey: secret.New(env["ND_API_KEY"]),
				DBHost: env["ND_DB_HOST"], DBName: env["ND_DB_NAME"], DBUser: env["ND_DB_USER"], DBPassword: secret.New(env["ND_DB_PASS"]),
			}, nil
		}
		source = n
	}
	inv, reports, rejected, err := inventory.Load(ctx, source)
	if err != nil {
		return nil, err
	}
	if dest != nil {
		for _, rep := range reports {
			if rep.CacheStatus != "" {
				*dest = append(*dest, inventoryStatus{Status: rep.CacheStatus, FetchedAt: rep.FetchedAt, RefreshFailed: rep.RefreshErr != nil, WriteFailed: rep.WriteErr != nil})
			}
		}
	}
	if purpose != historyOnly && slices.ContainsFunc(reports, func(rep inventory.Report) bool {
		return rep.Stale || rep.CacheStatus == inventory.CacheStale || rep.RefreshErr != nil
	}) {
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
