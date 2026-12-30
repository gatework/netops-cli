package suite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	policy "github.com/gatework/baseline/operator"
	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"
)

// database resolves the same environment used by the professional CLIs.
func database(ctx context.Context, explicit string) (bootstrap.Env, string, string, error) {
	env, name, path, _, err := databaseProfile(ctx, explicit)
	return env, name, path, err
}

// Resolve the path and environment settings from one profile read.
func databaseProfile(ctx context.Context, explicit string) (bootstrap.Env, string, string, *bootstrap.Environment, error) {
	// Service accounts may provide explicit config and data roots without HOME.
	home, _ := os.UserHomeDir()
	env := bootstrap.Env{App: "netops", Home: home, Environ: bootstrap.Environ(os.Environ())}
	name, _, profile, err := env.SuiteProfile(ctx, explicit, "")
	if err != nil {
		return env, "", "", nil, err
	}
	path, err := store.Path(env.DatabaseTarget(name), name)
	return env, name, path, profile, err
}

const currentMembers = `WITH ranked AS (
 SELECT m.*, c.module,c.started_at,c.finished_at,row_number() over (
  PARTITION BY c.module,m.device_key ORDER BY coalesce(nullif(c.finished_at,''),c.started_at) DESC,c.collection_id DESC
 ) AS rank FROM v1_members m JOIN v1_collections c USING(collection_id)
 WHERE (?1='' OR c.collection_id=?1)
) `

func check(ctx context.Context, in input) (input, error) {
	result, err := readAssessments(ctx, in)
	if err != nil {
		return nil, err
	}
	return result.document(), nil
}

func readAssessments(ctx context.Context, in input) (*taskResult, error) {
	selected, err := parseDeviceScope(in)
	if err != nil {
		return nil, err
	}
	_, env, path, profile, err := databaseProfile(ctx, property(in, "environment"))
	if err != nil {
		return nil, err
	}
	doc, err := pagedOutcome("check", in)
	if err != nil {
		return nil, err
	}
	missing := &assessmentGaps{collect: map[string][]string{}}
	timing := newDiagnosisTiming(profile, property(in, "collection") != "")
	doc.environment = env
	ctx = store.WithPrivateEnvironment(ctx, env)
	err = store.Read(ctx, path, func(db *sql.DB) error {
		return timing.readChecks(ctx, db, property(in, "collection"), selected.selector, doc, missing)
	})
	if errors.Is(err, fs.ErrNotExist) {
		doc.gap("environment_missing")
		return doc, nil
	}
	if err != nil {
		return nil, err
	}
	if missing.any || doc.total == 0 {
		doc.gap("assessment_unavailable")
	}
	doc.status = term.AssessmentStatus(len(doc.issues) > 0, doc.status == "findings", false)
	missing.suggest(doc, env, selected.exclude, property(in, "collection") != "")
	return doc, nil
}

// A collection exists separately from its evaluation. Replay indexed
// configuration evidence first. No live recommendation can widen the
// authorized, observed scope to the caller's entire selection.
type assessmentGaps struct {
	any     bool
	replay  []store.MemberRef
	collect map[string][]string
}

var baselineReplay = sync.OnceValue(func() operator.Operation {
	ops := policy.AtomicOperations()
	bindEvidenceReads(ops)
	op, _ := lookup(ops, "baseline.assess")
	return op
})

func (g *assessmentGaps) suggest(doc *taskResult, env string, exclude []string, pinned bool) {
	for _, ref := range g.replay {
		doc.addAction(baselineReplay(), input{"environment": env, "collection_id": ref.CollectionID, "device_key": ref.DeviceKey})
	}
	if pinned {
		return
	}
	for _, module := range slices.Sorted(maps.Keys(g.collect)) {
		action := assessmentAction(module)
		if action != "" {
			doc.suggestTargets(action, env, input{"exclude": exclude}, g.collect[module])
		}
	}
}

func (g *assessmentGaps) record(doc *taskResult, ref store.MemberRef, d device.Device, module string, replay bool) {
	g.any = true
	if replay {
		// A single-device operation is useful only for a row on this page.
		// Bound the number of suggestions independently of the number of checks.
		if doc.total > doc.offset && doc.total <= doc.offset+doc.limit && len(g.replay) < 3 && !slices.Contains(g.replay, ref) {
			g.replay = append(g.replay, ref)
		}
		return
	}
	if d.Validate() == nil {
		g.collect[module] = append(g.collect[module], "id="+d.ID+",ip="+d.Mgmt.String())
	}
}

func assessmentAction(module string) string {
	switch module {
	case "baseline":
		return "baseline.check.collect"
	case "wireless":
		return "wireless.health.collect"
	case "fabric", "swtele", "netops":
		return module + ".collect"
	default:
		return ""
	}
}

func safeField(v any) string {
	if v == nil {
		return ""
	}
	return strings.ToValidUTF8(fmt.Sprint(v), "�")
}

type deviceScope struct {
	include, exclude []string
	selector         device.Selector
}

func parseDeviceScope(in input) (deviceScope, error) {
	var scope deviceScope
	var err error
	scope.include, err = conditions(in["select"])
	if err != nil {
		return scope, ncli.WithIssue(err, "select", "invalid_value")
	}
	scope.exclude, err = conditions(in["exclude"])
	if err != nil {
		return scope, ncli.WithIssue(err, "exclude", "invalid_value")
	}
	scope.selector, err = device.ParseSelection(scope.include, scope.exclude)
	if err != nil {
		field := "exclude"
		if _, err := device.ParseSelection(scope.include, nil); err != nil {
			field = "select"
		}
		return scope, ncli.WithIssue(fmt.Errorf("%w: --%s 设备选择条件无效", ncli.ErrUsage, field), field, "invalid_value")
	}
	return scope, nil
}

func conditions(value any) ([]string, error) {
	switch list := value.(type) {
	case []string:
		return list, nil
	case []any:
		out := make([]string, len(list))
		for i, v := range list {
			s, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("%w: 选择器须为字符串", ncli.ErrUsage)
			}
			out[i] = s
		}
		return out, nil
	case nil:
		return nil, nil
	default:
		return nil, fmt.Errorf("%w: 选择器须为字符串列表", ncli.ErrUsage)
	}
}

// Ask for evidence only when a fresh collection could fill a gap.
func needsAssessment(status string) bool {
	switch status {
	case "", "unassessed", "incomplete", "insufficient_evidence", "error", "partial", "failed", "not_requested", "skipped", "unknown", "unverified":
		return true
	default:
		return false
	}
}

type claimScope struct {
	refs       []store.MemberRef
	devices    map[store.MemberRef]device.Device
	conflicts  map[store.MemberRef]bool
	unverified bool
}

// Resolve the caller's scope once before validating private receipts. Never
// authorize historical results using today's inventory or device labels.
func authorizedClaims(ctx context.Context, db *sql.DB, sel device.Selector, scope string, args ...any) (claimScope, error) {
	const members = `SELECT DISTINCT r.module,r.collection_id,r.device_key,p.device_json
 FROM ranked r LEFT JOIN private_members p USING(collection_id,device_key) `
	rows, err := db.QueryContext(ctx, currentMembers+members+scope, args...)
	if err != nil {
		return claimScope{}, err
	}
	defer rows.Close()
	out := claimScope{devices: make(map[store.MemberRef]device.Device)}
	for rows.Next() {
		var module string
		var ref store.MemberRef
		var pinned []byte
		if err := rows.Scan(&module, &ref.CollectionID, &ref.DeviceKey, &pinned); err != nil {
			return claimScope{}, err
		}
		d, ok := historicalDevice(pinned)
		if len(pinned) == 0 || !ok {
			out.unverified = operator.DeviceAuthorization(ctx) == nil
			continue
		}
		if authorizedDevice(ctx, module, d) && sel.Match(d) {
			out.refs = append(out.refs, ref)
			out.devices[ref] = d
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return claimScope{}, err
	}
	out.conflicts, err = store.ReadIdentityConflicts(ctx, db, out.refs)
	return out, err
}

func (t diagnosisTiming) assessmentIssue(module, finished, observed string) string {
	if t.asOf.IsZero() {
		return ""
	}
	for _, value := range []string{finished, observed} {
		at, _ := time.Parse(time.RFC3339Nano, value)
		if reason := t.issue(module, at); reason != "" {
			return reason
		}
	}
	return ""
}

func (t diagnosisTiming) readChecks(ctx context.Context, db *sql.DB, collection string, sel device.Selector, doc *taskResult, missing *assessmentGaps) error {
	claims, err := authorizedClaims(ctx, db, sel, "WHERE r.rank=1", collection)
	if err != nil {
		return err
	}
	if claims.unverified {
		doc.gap("assessment_scope_unverified")
	}
	if len(claims.refs) == 0 {
		return nil
	}
	refs, err := json.Marshal(claims.refs)
	if err != nil {
		return err
	}
	// Reuse the exact selected references in this Read generation. Avoid a
	// second ranking and a private device JSON decode for every finding.
	rows, err := db.QueryContext(ctx, `SELECT r.collection_id,c.module,r.failure,r.device_key,
 f.rule,f.status,f.severity,f.observation_id,c.finished_at,
 CASE WHEN coalesce(f.observation_id,'')='' THEN coalesce(cfg.observed_at,c.finished_at) ELSE o.observed_at END,
 cfg.observed_at FROM json_each(?) j
 JOIN v1_members r ON r.collection_id=json_extract(j.value,'$.collection_id') AND r.device_key=json_extract(j.value,'$.device_key')
 JOIN v1_collections c USING(collection_id) JOIN v1_devices d USING(device_key)
 LEFT JOIN v1_findings f USING(collection_id,device_key)
 LEFT JOIN v1_coverage cfg ON c.module='baseline' AND cfg.collection_id=r.collection_id AND cfg.device_key=r.device_key
 AND cfg.dimension='configuration' AND cfg.status='complete' AND cfg.source IN ('stored','collected','reused')
 AND EXISTS(SELECT 1 FROM v1_observations raw WHERE raw.collection_id=r.collection_id AND raw.device_key=r.device_key
 AND raw.sequence=0 AND raw.observed_at=cfg.observed_at AND raw.status='complete' AND raw.bytes>0)
 LEFT JOIN v1_observations o ON o.collection_id=r.collection_id AND o.device_key=r.device_key AND o.observation_id=f.observation_id
 ORDER BY d.device_id,c.module,r.device_key,f.rule,f.status,f.severity,f.observation_id`, string(refs))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var collection, module, failure, key string
		var rule, status, severity, obs, finished, observed, configAt sql.NullString
		if err := rows.Scan(&collection, &module, &failure, &key, &rule, &status, &severity, &obs, &finished, &observed, &configAt); err != nil {
			return err
		}
		ref := store.MemberRef{CollectionID: collection, DeviceKey: key}
		d := claims.devices[ref]
		if claims.conflicts[ref] {
			missing.any = true
			doc.gapAt("identity_conflict", collection, key)
			continue
		}
		reason := t.assessmentIssue(module, finished.String, observed.String)
		if reason != "" {
			doc.gapAt(reason, collection, key)
		}
		if status.String == "fail" || status.String == "findings" {
			doc.status = "findings"
		}
		state := status.String
		if state == "" {
			state = "unassessed"
		}
		if module == "baseline" && rule.Valid {
			rule.String, err = policy.PublicRule(rule.String)
			if err != nil {
				return err
			}
		}
		doc.addRow(input{"collection_id": collection, "module": module, "device_id": d.ID, "status": state, "rule": rule.String, "severity": severity.String, "observation_id": obs.String, "failure": failure}, collection, obs.String)
		if reason != "" || !rule.Valid || failure != "" || needsAssessment(status.String) {
			replay := configAt.Valid && failure == "" && t.assessmentIssue(module, finished.String, configAt.String) == ""
			missing.record(doc, ref, d, module, replay)
		}
	}
	return errors.Join(rows.Err())
}
