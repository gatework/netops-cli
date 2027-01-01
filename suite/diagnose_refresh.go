package suite

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
)

func (d *Diagnosis) refreshDomains() []string {
	if d.Window != nil {
		return nil
	}
	if c := d.ControllerCoverage; c != nil && c.Basis == "unavailable" {
		return nil
	}
	var mods []string
	for _, mod := range diagnosisDomains(d.To) {
		// A wireless complaint is not approval to dial every inventory
		// source whose offline evidence could not be joined.
		if d.wirelessTicket() && mod != "wireless" {
			continue
		}
		for _, gap := range d.Gaps {
			if gap == "runtime_time_skew" && mod != "baseline" && slices.ContainsFunc(d.Steps, func(step DiagnosticStep) bool { return step.Module == mod }) {
				mods = append(mods, mod)
				break
			}
			reason, ok := strings.CutPrefix(gap, mod+".")
			if !ok {
				continue
			}
			if canRefresh(reason) {
				mods = append(mods, mod)
				break
			}
		}
	}
	return mods
}

func canRefresh(reason string) bool {
	switch reason {
	case "collection_unavailable", "incomplete_collection", "mixed_collection", "incomplete_controller_scope",
		"receipt_unverified", "stale_evidence", "incomplete", "coverage_incomplete",
		"authorization_time_unverified", "invalid_configuration", "assessment_unavailable", "authorization_unobserved", "authorization_unverified",
		"incomplete_station_evidence", "unconfirmed_capture", "time_unverified",
		"client_coverage_incomplete", "member_incomplete", "private_evidence_unavailable", "incomplete_account_scope",
		"path_evidence_time_unavailable", "forwarding_unconfirmed", "endpoint_unconfirmed":
		return true
	}
	return strings.HasPrefix(reason, "missing_")
}

type collector func(context.Context, DiagnoseRequest, string) (string, error)

// Neither a preview nor a collector needs the user's account or destination.
func (req DiagnoseRequest) refreshScope() DiagnoseRequest {
	return DiagnoseRequest{Environment: req.Environment, Select: req.Select, Exclude: req.Exclude}
}

// Keep successful sources pinned, including when a concurrent caller publishes
// a newer batch. Never substitute the previous success for a failed refresh.
func refreshDiagnosis(ctx context.Context, req DiagnoseRequest, previous Diagnosis, collect collector) (Diagnosis, error) {
	if req.hasWindow() || previous.Window != nil {
		return Diagnosis{}, fmt.Errorf("%w: 报障时段不能补采", ncli.ErrUsage)
	}
	if len(req.Collections) != 0 {
		return Diagnosis{}, fmt.Errorf("%w: 固定采集不能同时补采", ncli.ErrUsage)
	}
	mods := previous.refreshDomains()
	if len(mods) == 0 {
		return previous, nil
	}
	req.Collections = nil
	req.Environment = previous.Environment
	for _, ref := range previous.Collections {
		if !slices.Contains(mods, ref.Module) {
			req.Collections = append(req.Collections, ref.Module+"="+ref.ID)
		}
	}
	var failed []string
	for _, mod := range mods {
		if err := ctx.Err(); err != nil {
			return Diagnosis{}, err
		}
		id, err := collect(ctx, req.refreshScope(), mod)
		if ctx.Err() != nil {
			return Diagnosis{}, ctx.Err()
		}
		if slices.ContainsFunc(previous.Collections, func(r pathCollection) bool { return r.Module == mod && r.ID == id }) {
			id = ""
		}
		if err != nil || id == "" {
			failed = append(failed, collectionFailureReasons(mod, err)...)
			if req.Account != "" {
				continue
			}
		}
		if id != "" {
			req.Collections = append(req.Collections, mod+"="+id)
		}
	}
	result := newDiagnosis(req, previous.Environment, previous.Target, previous.To)
	hasWireless := slices.ContainsFunc(req.Collections, func(pin string) bool { return strings.HasPrefix(pin, "wireless=") })
	if req.Account != "" && !hasWireless {
		result.Target = ""
		result.gap("wireless.incomplete_account_scope")
	} else if len(req.Collections) > 0 {
		var err error
		result, err = diagnoseEndpoint(ctx, req, false)
		if err != nil {
			return Diagnosis{}, err
		}
	}
	for _, reason := range failed {
		result.gap(reason)
	}
	if len(result.NextSteps) == 0 {
		result.summarize()
	}
	return result, nil
}

func collectionFailureReasons(module string, err error) []string {
	reasons := []string{module + ".collection_failed"}
	for _, code := range failure.Classify(err) {
		if code != failure.CodeInternal {
			reasons = append(reasons, module+".collection_"+code.String())
		}
	}
	return reasons
}

func collectEvidence(ctx context.Context, req DiagnoseRequest, module string) (string, error) {
	id := diagnosticAction(module)
	op, err := lookup(followUpOperations(), id)
	if err != nil || op.Effect != "collect" {
		return "", errors.New("diagnose: unavailable read-only collector")
	}
	registry, err := operator.NewRegistry([]operator.Operation{op})
	if err != nil {
		return "", err
	}
	if len(req.Select) == 0 {
		return "", ncli.WithIssue(ncli.ErrUsage, "select", "required")
	}
	args := req.collectionArguments(module)
	ctx, committed := evidence.TrackCollection(ctx, module)
	doc, err := registry.Call(ctx, id, args, operator.Grants{"collect": true})
	if status := property(doc, "status"); err == nil && status != "ok" && status != "findings" {
		err = errors.New("diagnose: incomplete collection")
	}
	published := committed()
	if published == "" {
		return "", errors.Join(err, errors.New("diagnose: missing or ambiguous publication"))
	}
	return published, err
}

func diagnosticAction(module string) string {
	if module == "swtele" {
		return "swtele.refresh"
	}
	if module == "baseline" {
		return "baseline.check.collect"
	}
	return module + ".collect"
}

// A proposed follow-up has the same scope and freshness as a CLI refresh.
func (req DiagnoseRequest) collectionArguments(module string) input {
	args := input{"environment": req.Environment, "max-age": "0s", "select": req.Select}
	if len(req.Exclude) > 0 {
		args["exclude"] = req.Exclude
	}
	if module == "swtele" {
		delete(args, "max-age")
	}
	return args
}
