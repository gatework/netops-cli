package suite

import (
	"context"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/controller"
)

// Capture one authorized inventory snapshot for the source, destination,
// account, reverse IP check and path. A current refresh pins its receipt,
// but still needs the current scope. Only explicitly pinned batches use their original inventory.
func (q *pathRequest) bindControllerScopes(ctx context.Context, profile *bootstrap.Environment, timing diagnosisTiming) []device.Device {
	var targets []device.Device
	if timing.asOf.IsZero() {
		return nil
	}
	var inv *device.Inventory
	if profile != nil && profile.Inventory != "" {
		var err error
		inv, err = inventory.ReadFile(ctx, profile.Inventory)
		if err != nil {
			inv = nil
		}
	}
	for i := range q.controllers {
		scope := &q.controllers[i]
		if inv == nil {
			scope.Unavailable = true
			continue
		}
		scope.Expected = make(map[string]bool)
		scope.NotBefore = timing.asOf.Add(-timing.runtimeTTL)
		scope.NotAfter = timing.asOf
		for _, d := range inv.Select(q.endpointSelector(i)) {
			if d.Platform == controller.H3C && authorizedDevice(ctx, "wireless", d) {
				scope.Expected[identity(d)] = true
				if i == 0 {
					targets = append(targets, d)
				}
			}
		}
	}
	return targets
}

// The station selector and the inventory comparison must always describe
// the same endpoint, even when the other end of the path is in another site.
func (q *pathRequest) endpointSelector(i int) device.Selector {
	if region := [2]string{q.SrcScope.Region, q.DstScope.Region}[i]; region != "" {
		return q.Selector.WithSites(region)
	}
	return q.regionalSelector()
}

func (d *Diagnosis) uncertainControllers() bool {
	return d.ControllerCoverage != nil && !d.ControllerCoverage.Complete
}

func (d *Diagnosis) coverageHint() string {
	c := d.ControllerCoverage
	switch {
	case c.Basis == "unavailable":
		return "无法核对当前控制器清单。请检查所选环境的清单，暂不确认唯一终端。"
	case c.Observed < c.Expected:
		if d.byAccount {
			return "所选范围有控制器未参与本轮采集。请先查看无线采集覆盖，或提供报障时的终端 IP 或 MAC。"
		}
		return "所选范围有控制器未参与本轮采集。请先核对缺失设备的终端表和采集时间。"
	default:
		return "请核对所选控制器身份、终端表完整性和采集时间，暂不确认唯一关联。"
	}
}

func (d *Diagnosis) noteCoverage(coverage wireless.ClientCoverage) {
	if coverage.Basis != "" {
		d.ControllerCoverage = &coverage
	}
}

// Prioritize a bounded read of the missing controllers. Never drop a
// selector to obtain a broader follow-up, or recommend a live collection.
func (d *Diagnosis) coverageTargets() []string {
	const maxHints = 3
	keys := d.ControllerCoverage.Unverified
	return keys[:min(len(keys), maxHints)]
}

func (d *Diagnosis) suggestCoverage(t *taskResult) {
	op, err := lookup(followUpOperations(), "wireless.coverage")
	if err != nil || op.Effect != "read" {
		return
	}
	for _, key := range d.coverageTargets() {
		t.addAction(op, input{"environment": d.Environment, "device_key": key})
	}
}
