package suite

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/operator"
)

const (
	sampleInterval = 5 * time.Minute
	sampleRounds   = 3
	sampleLimit    = 4
)

var sampleToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$`)

type samplePlan struct {
	ssh         bootstrap.SSHSettings
	Environment string          `json:"environment"`
	Module      string          `json:"module"`
	Ticket      string          `json:"ticket"`
	Devices     []string        `json:"devices"`
	Dimensions  []string        `json:"dimensions"`
	Config      bool            `json:"running_config_each_round"`
	Interval    string          `json:"interval"`
	Duration    string          `json:"duration"`
	Rounds      int             `json:"rounds"`
	Digest      evidence.Digest `json:"digest,omitempty"`
	dir         string
	targets     []device.Device
}

func sampleDimensions(module string) []string {
	switch module {
	case "swtele":
		return []string{"interfaces", "counters", "rates", "optics"}
	case "wireless":
		return []string{"clients", "dot1x_sessions", "mac_sessions", "access_points"}
	case "fabric":
		return []string{"configuration", "vpc", "port_channels", "interfaces"}
	}
	return nil
}

func sampleProfile(ctx context.Context, env string) (*bootstrap.Environment, string, error) {
	_, _, _, p, err := databaseProfile(bootstrap.ReloadRoot(ctx), env)
	if err != nil {
		return nil, "", err
	}
	if p == nil || p.Paths.Dir == "" {
		return nil, "", bootstrap.FieldError("environment")
	}
	paths, err := p.Paths.Module("netops")
	if err != nil {
		return nil, "", err
	}
	dir := filepath.Join(paths.Jobs(), "samples")
	return p, dir, bootstrap.CheckManagedPath(p.Paths.Dir, dir)
}

func (p samplePlan) selectors() []string {
	out := make([]string, len(p.Devices))
	for i, id := range p.Devices {
		out[i] = "id=" + id
	}
	return out
}

func (p samplePlan) native(ctx context.Context, preview bool) (input, error) {
	id := p.Module + ".collect"
	args := input{"environment": p.Environment, "dimension": p.Dimensions, "select": p.selectors()}
	if p.Module == "swtele" {
		args["native-only"] = true
	}
	var grants operator.Grants
	if preview {
		id += ".preview"
	} else {
		args["max-age"] = "0s"
		grants = operator.Grants{"collect": true}
	}
	op, err := lookup(nativePreviews(), id)
	if err != nil {
		return nil, err
	}
	reg, err := operator.NewRegistry([]operator.Operation{op})
	if err != nil {
		return nil, err
	}
	return reg.Call(ctx, id, args, grants)
}

func (p samplePlan) guard(ds []device.Device) error {
	if len(ds) != len(p.targets) {
		return operator.ErrDenied
	}
	keys := make(map[string]bool, len(ds))
	for _, d := range p.targets {
		keys[identity(d)] = true
	}
	sel, err := device.ParseSelection(p.selectors(), nil)
	if err != nil {
		return err
	}
	return matchPreview(keys, sel)(ds)
}

func (p samplePlan) resolve(ctx context.Context) (samplePlan, error) {
	p.Dimensions = sampleDimensions(p.Module)
	p.Devices = slices.Clone(p.Devices)
	slices.Sort(p.Devices)
	if p.Dimensions == nil || !sampleToken.MatchString(p.Ticket) || len(p.Devices) == 0 || len(p.Devices) > sampleLimit || len(slices.Compact(p.Devices)) != len(p.Devices) {
		return p, fmt.Errorf("%w: 请提供模块、工单号和 1 至 4 个不同的设备 ID", ncli.ErrUsage)
	}
	profile, dir, err := sampleProfile(ctx, p.Environment)
	if err != nil {
		return p, err
	}
	inv, err := inventory.ReadFile(ctx, profile.Inventory)
	if err != nil {
		return p, err
	}
	p.ssh = profile.SSH
	p.Environment, p.dir, p.Config = profile.Name, dir, p.Module == "fabric"
	p.Interval, p.Duration, p.Rounds = sampleInterval.String(), (sampleRounds * sampleInterval).String(), sampleRounds
	p.Digest, p.targets = "", nil
	var keys []string
	for _, id := range p.Devices {
		d, ok := inv.Lookup(id)
		if !ok || !sampleToken.MatchString(id) || d.ID != id {
			return p, fmt.Errorf("%w: 请指定静态清单中精确的设备 ID", ncli.ErrUsage)
		}
		keys = append(keys, identity(d))
		p.targets = append(p.targets, d)
	}
	doc, err := p.native(ctx, true)
	if err != nil {
		return p, err
	}
	scope, err := collection.DecodePreview(doc)
	if err != nil {
		return p, err
	}
	if err = p.guard(scope.Targets); err != nil {
		return p, err
	}
	if err = collection.ValidateTargets(ctx, scope.Targets); err != nil {
		return p, err
	}
	body, err := json.Marshal([]any{"sample.v1", dir, p, keys, p.ssh, scope.Dimensions})
	if err != nil {
		return p, err
	}
	p.Digest = evidence.DigestOf(body)
	return p, nil
}
