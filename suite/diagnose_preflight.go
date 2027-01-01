package suite

import (
	"context"
	"slices"
	"sync"

	baseline "github.com/gatework/baseline/operator"
	fabric "github.com/gatework/fabric/operator"
	wireless "github.com/gatework/wireless/operator"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/operator"
	telemetry "github.com/gatework/swtele/operator"
)

// CollectionPreview is a pointer to a controlled task, never a grant or a
// runnable next action. The managed server re-authorizes the original scope.
type CollectionPreview struct {
	Module  string `json:"module"`
	Tool    string `json:"tool"`
	Targets int    `json:"targets,omitempty"`
	Limit   int    `json:"limit"`
	Reason  string `json:"reason,omitempty"`
}

type previewFunc func(context.Context, DiagnoseRequest, string) (collection.Preview, error)

// Native previews return execution identities. The public Fabric projection
// deliberately returns opaque references and cannot authorize a device dial.
var nativePreviews = sync.OnceValue(func() []operator.Operation {
	return slices.Concat(baseline.Operations(), fabric.Operations(), wireless.Operations(), telemetry.Operations())
})

// The proposal and the preflight for an explicitly authorized refresh
// must inspect the same native device set and bypass cached values.
func switchPreviewOptions(args input) {
	args["max-age"], args["native-only"] = "0s", true
}

func previewEvidence(ctx context.Context, req DiagnoseRequest, module string) (collection.Preview, error) {
	op, err := lookup(nativePreviews(), module+".collect.preview")
	if err != nil || op.Effect != "read" {
		return collection.Preview{}, operator.ErrDenied
	}
	live, err := lookup(followUpOperations(), diagnosticAction(module))
	if err != nil || live.Effect != "collect" {
		return collection.Preview{}, operator.ErrDenied
	}
	args := req.collectionArguments(module)
	if err := operator.InputValidator(live.InputSchema)(args); err != nil {
		return collection.Preview{}, err
	}
	props, _ := op.InputSchema["properties"].(input)
	delete(args, "max-age")
	if module == "swtele" {
		switchPreviewOptions(args)
	} else if props["native-only"] != nil {
		args["native-only"] = true
	}
	registry, err := operator.NewRegistry([]operator.Operation{op})
	if err != nil {
		return collection.Preview{}, err
	}
	doc, err := registry.Call(ctx, op.ID, args, nil)
	if err != nil {
		return collection.Preview{}, err
	}
	return collection.DecodePreview(doc)
}

func guardedRefresh(ctx context.Context, req DiagnoseRequest, previous Diagnosis) (Diagnosis, error) {
	_, _, _, profile, err := databaseProfile(ctx, previous.Environment)
	var inv *device.Inventory
	if err == nil && profile != nil && profile.Inventory != "" {
		inv, _ = inventory.ReadFile(ctx, profile.Inventory)
	}
	return admitRefresh(ctx, req, previous, inv, previewEvidence, collectEvidence)
}

func admitRefresh(ctx context.Context, req DiagnoseRequest, previous Diagnosis, inv *device.Inventory, preview previewFunc, collect collector) (Diagnosis, error) {
	ctx = operator.WithParallelLimit(ctx, collection.MaxSyncParallel)
	req.Environment = previous.Environment
	sel, selectionErr := device.ParseSelection(req.Select, req.Exclude)
	var plans []CollectionPreview
	allowed := map[string]map[string]bool{}
	blocked := false
	for _, mod := range previous.refreshDomains() {
		if err := ctx.Err(); err != nil {
			return Diagnosis{}, err
		}
		plan := CollectionPreview{Module: mod, Tool: mod + "_collection_plan", Limit: collection.MaxSyncTargets}
		if mod == "swtele" {
			plan.Limit = telemetry.MaxQueryRefresh
		}
		keys := map[string]bool{}
		plan.Reason = "preview_unavailable"
		if inv != nil && selectionErr == nil && len(req.Select) > 0 {
			if scope, err := preview(ctx, req.refreshScope(), mod); err == nil {
				plan.Reason = plan.check(ctx, inv, sel, req.Select, scope, keys)
			} else if failure.Primary(err) == failure.CodeUnsupported || operator.ErrorIssue(err).Code == "unsupported" {
				plan.Reason = "unsupported_capability"
			}
		}
		if plan.Reason != "" {
			blocked = true
		}
		plans = append(plans, plan)
		allowed[mod] = keys
	}
	if err := ctx.Err(); err != nil {
		return Diagnosis{}, err
	}
	if blocked {
		previous.Gaps = slices.Clone(previous.Gaps)
		previous.Previews = plans
		for _, plan := range plans {
			if plan.Reason != "" {
				previous.gap(plan.Module + "." + plan.Reason)
			}
		}
		return previous, nil
	}
	return refreshDiagnosis(ctx, req, previous, func(ctx context.Context, r DiagnoseRequest, mod string) (string, error) {
		ctx = collection.WithTargetGuard(ctx, matchPreview(allowed[mod], sel))
		return collect(ctx, r, mod)
	})
}

func identity(d device.Device) string { return cache.DeviceKey(d, d.Labels["view"]) }

func explicitDevice(selectors []string, d device.Device) bool {
	return len(selectors) == 1 && (selectors[0] == "id="+d.ID || selectors[0] == "ip="+d.Mgmt.String() || selectors[0] == d.Mgmt.String())
}

func (p *CollectionPreview) check(ctx context.Context, inv *device.Inventory, sel device.Selector, include []string, scope collection.Preview, keys map[string]bool) string {
	p.Targets = len(scope.Targets)
	total := inv.Len()
	if p.Module == "swtele" {
		total = scope.InventorySize
	}
	if p.Targets == 0 || total < p.Targets {
		return "preview_unavailable"
	}
	fleet := len(inv.Select(sel)) == inv.Len() || p.Targets == total
	if p.Targets > p.Limit || fleet && (p.Targets > 1 || !explicitDevice(include, scope.Targets[0])) {
		return "refresh_scope"
	}
	for _, d := range scope.Targets {
		full, ok := inv.ByAddr(d.Mgmt)
		key := identity(d)
		if !ok || keys[key] || identity(full) != key || !sel.Match(full) {
			return "preview_mismatch"
		}
		keys[key] = true
	}
	if collection.ValidateTargets(ctx, scope.Targets) != nil {
		return "preview_denied"
	}
	return ""
}

func matchPreview(keys map[string]bool, sel device.Selector) func([]device.Device) error {
	return func(actual []device.Device) error {
		if len(actual) != len(keys) {
			return operator.ErrDenied
		}
		seen := make(map[string]bool, len(keys))
		for _, d := range actual {
			k := identity(d)
			if seen[k] || !keys[k] || !sel.Match(d) {
				return operator.ErrDenied
			}
			seen[k] = true
		}
		return nil
	}
}
