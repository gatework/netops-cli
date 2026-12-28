package suite

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"slices"
	"time"

	policy "github.com/gatework/baseline/operator"
	fabric "github.com/gatework/fabric/operator"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
)

const complianceID = "netops.fabric.compliance"

// A correlation never upgrades a Fabric verdict. Preserve both pins and
// expose only counts from an already stored, independently evaluated policy.
type complianceReport struct {
	Subject    string           `json:"subject_id"`
	Fabric     complianceSource `json:"fabric"`
	Baseline   complianceSource `json:"baseline"`
	Evaluation string           `json:"evaluation_id,omitempty"`
	Matched    bool             `json:"same_configuration"`
	Counts     map[string]int   `json:"baseline_counts"`
}
type complianceSource struct {
	Module     string    `json:"module"`
	Collection string    `json:"collection_id"`
	ObservedAt time.Time `json:"observed_at,omitzero"`
}

func fabricComplianceOperation() operator.Operation {
	ref := input{"type": "string", "pattern": "^[a-zA-Z0-9_.:-]+$", "minLength": 1, "maxLength": 160}
	props := input{"environment": input{"type": "string", "pattern": bootstrap.EnvironmentNamePattern},
		"fabric_collection_id": ref, "baseline_collection_id": ref, "subject_id": ref, "evaluation_id": ref}
	return operator.Operation{
		ID: complianceID, Effect: "read", Description: "按 Fabric 设备引用核对两个固定批次的配置和观测时间，仅汇总独立 Baseline 的已有评估。Fabric 基线判定请单独调用 fabric.baseline.evaluate。",
		InputSchema:  input{"type": "object", "properties": props, "additionalProperties": false, "required": []string{"fabric_collection_id", "baseline_collection_id", "subject_id"}},
		OutputSchema: taskSchema(operator.ResultSchemaFor[complianceReport]()), Invoke: correlateCompliance,
	}.WithResultVersions(1)
}

func correlateCompliance(ctx context.Context, args input) (input, error) {
	caller, ok := operator.CallerFrom(ctx)
	allow := operator.DeviceAuthorization(ctx)
	if !ok || len(caller.Key) != 32 || caller.Managed && allow == nil {
		return nil, operator.ErrDenied
	}
	_, env, path, profile, err := databaseProfile(ctx, property(args, "environment"))
	if err != nil {
		return nil, err
	}
	if caller.Environment != env {
		return nil, operator.ErrDenied
	}
	f := store.CollectionRef{Environment: env, Module: "fabric", ID: property(args, "fabric_collection_id")}
	b := store.CollectionRef{Environment: env, Module: "baseline", ID: property(args, "baseline_collection_id")}
	report := complianceReport{Subject: property(args, "subject_id"), Fabric: complianceSource{Module: f.Module, Collection: f.ID},
		Baseline: complianceSource{Module: b.Module, Collection: b.ID}, Evaluation: property(args, "evaluation_id"), Counts: map[string]int{}}
	result := newOutcome("fabric.compliance")
	ctx = store.WithPrivateEnvironment(ctx, env)
	// Discard even a successful inner read on a database generation change.
	err = store.Read(ctx, path, func(db *sql.DB) error {
		keys, err := store.HandoffKeys(ctx, path, f)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(keys, func(key string) bool { return fabric.DeviceReference(caller, key) == report.Subject })
		if i < 0 {
			return store.ErrReplayUnavailable
		}
		key := keys[i]
		fm, err := store.PinnedMemberInView(ctx, db, f, key)
		if err != nil {
			return err
		}
		if allow != nil && !allow(f.Module, fm.Device) {
			return store.ErrReplayUnavailable
		}
		bm, err := store.PinnedMemberInView(ctx, db, b, key)
		if err != nil {
			return err
		}
		if allow != nil && !allow(b.Module, bm.Device) {
			return store.ErrReplayUnavailable
		}
		report.Matched = report.match(ctx, result, fm, bm, newDiagnosisTiming(profile, true).configTTL)
		if !report.Matched {
			return ctx.Err()
		}
		rows, err := store.EvaluatedOutcomes(ctx, path, b, report.Evaluation, []string{key})
		if errors.Is(err, store.ErrEvaluationRequired) {
			result.gap("baseline.evaluation_required")
			return nil
		}
		if errors.Is(err, store.ErrReplayUnavailable) {
			result.gap("baseline.assessment_unavailable")
			return nil
		}
		if err != nil {
			return err
		}
		report.count(result, rows, store.ObservationID(b.ID, key, 0))
		return nil
	})
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, store.ErrReplayUnavailable), errors.Is(err, store.ErrUnattestedCommand):
		result.gap("source_unavailable")
	case err != nil:
		return nil, err
	}
	doc := result.document()
	doc["result"] = report
	return doc, nil
}

func (r *complianceReport) match(ctx context.Context, result *taskResult, fm, bm store.VerifiedMember, ttl time.Duration) bool {
	fo, ok := fabricConfig(fm)
	bo, valid := baselineConfig(bm)
	if !ok || !valid {
		result.gap("configuration_unverified")
		return false
	}
	ft, bt := fo.RecordedAt, bo.RecordedAt
	r.Fabric.ObservedAt, r.Baseline.ObservedAt = ft, bt
	if ft.After(result.generated) || bt.After(result.generated) || ft.Sub(bt).Abs() > ttl {
		result.gap("configuration_time_unverified")
		return false
	}
	if !sameConfig(ctx, fo, bo) {
		result.gap("configuration_unmatched")
		return false
	}
	return true
}

func fabricConfig(m store.VerifiedMember) (capture.Output, bool) {
	r := m.Receipt
	if r.IdentityConflict() || r.Failure != "" || r.StorageFailure != "" || r.CloseFailure != "" || len(m.Proofs) != len(m.Capture.Outputs) {
		return capture.Output{}, false
	}
	found := false
	for _, d := range r.Dimensions {
		if d.Dimension == "configuration" {
			if found || !d.Status.Complete() || d.HasFallback() || !d.MatchesCommand(nxos.RunningConfig) {
				return capture.Output{}, false
			}
			found = true
		}
	}
	var out capture.Output
	for i, o := range m.Capture.Outputs {
		if o.Command != nxos.RunningConfig {
			continue
		}
		p := m.Proofs[i]
		if out.Command != "" || !o.OK() || p.Identity != cache.IdentityMatched || p.Source == cache.SourceFallback || p.Failure != "" || !p.ObservedAt.Equal(o.RecordedAt) || !policy.ValidConfigurationBody(o.Raw) {
			return capture.Output{}, false
		}
		out = o
	}
	return out, found && !out.RecordedAt.IsZero()
}

func baselineConfig(m store.VerifiedMember) (capture.Output, bool) {
	if m.Receipt.Source != cache.SourceCollected || len(m.Capture.Outputs) != 1 {
		return capture.Output{}, false
	}
	o := m.Capture.Outputs[0]
	return o, o.Command == "running-config" && o.OK() && policy.ConfigurationReceipt(m.Receipt, o.RecordedAt) && policy.ValidConfigurationBody(o.Raw)
}

// Ignore the recorded terminal wrapper, retaining command order and indentation.
func sameConfig(ctx context.Context, f, b capture.Output) bool {
	left, err := f.Body(ctx, nil)
	if err != nil || len(left) == 0 {
		return false
	}
	right, err := b.Body(ctx, nil)
	if err != nil || len(left) != len(right) {
		return false
	}
	for i, line := range left {
		if line.Text != right[i].Text {
			return false
		}
	}
	return true
}

func (r *complianceReport) count(result *taskResult, rows []assess.Observation, observation string) {
	for _, o := range rows {
		switch o.Status {
		case "disabled", "unsupported", "not_applicable", "waived":
			r.Counts[o.Status]++
			continue
		case "pass", "fail":
			if o.Policy != "" && o.ObservedAt.Equal(r.Baseline.ObservedAt) && o.ObservationID == observation {
				r.Counts[o.Status]++
				result.addEvidence(observation)
				if o.Status == "fail" {
					result.status = "findings"
				}
				continue
			}
		}
		r.Counts["unknown"]++
		result.gap("baseline.rule_unverified")
	}
	if r.Counts["pass"]+r.Counts["fail"] == 0 {
		result.gap("baseline.no_verified_outcomes")
	}
}
