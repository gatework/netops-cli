package suite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"

	policy "github.com/gatework/baseline/operator"
	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
)

// database resolves the same environment used by the professional CLIs.
func database(ctx context.Context, explicit string) (bootstrap.Env, string, string, error) {
	// Service accounts may provide explicit config and data roots without HOME.
	home, _ := os.UserHomeDir()
	env := bootstrap.Env{App: "netops", Home: home, Environ: bootstrap.Environ(os.Environ())}
	name, _, _, err := env.SuiteProfile(ctx, explicit, "")
	if err != nil {
		return env, "", "", err
	}
	path, err := store.Path(env.DatabaseTarget(name), name)
	return env, name, path, err
}

const currentMembers = `WITH ranked AS (
 SELECT m.*, c.module,c.started_at,c.finished_at,row_number() over (
  PARTITION BY c.module,m.device_key ORDER BY coalesce(nullif(c.finished_at,''),c.started_at) DESC,c.collection_id DESC
 ) AS rank FROM v1_members m JOIN v1_collections c USING(collection_id)
 WHERE (?1='' OR c.collection_id=?1)
) `

func check(ctx context.Context, in input) (input, error) {
	selected, err := parseDeviceScope(in)
	if err != nil {
		return nil, err
	}
	_, env, path, err := database(ctx, property(in, "environment"))
	if err != nil {
		return nil, err
	}
	doc, err := pagedOutcome("check", in)
	if err != nil {
		return nil, err
	}
	missing := map[string][]string{}
	ctx = store.WithPrivateEnvironment(ctx, env)
	err = store.Read(ctx, path, func(db *sql.DB) error {
		return readChecks(ctx, db, property(in, "collection"), selected.selector, doc, missing)
	})
	if errors.Is(err, fs.ErrNotExist) {
		doc.gap("environment_missing")
		if property(in, "collection") == "" {
			doc.suggest("baseline.check.collect", env, in)
			doc.suggest("wireless.health.collect", env, in)
		}
		return doc.document(), nil
	}
	if err != nil {
		return nil, err
	}
	if len(missing) > 0 || doc.total == 0 {
		doc.gap("assessment_unavailable")
	}
	if doc.total == 0 && property(in, "collection") == "" {
		doc.suggest("baseline.check.collect", env, in)
		doc.suggest("wireless.health.collect", env, in)
	}
	if property(in, "collection") != "" {
		return doc.document(), nil
	}
	for _, module := range slices.Sorted(maps.Keys(missing)) {
		action := assessmentAction(module)
		if action != "" {
			scope := input{"select": selected.include, "exclude": selected.exclude, "collection": in["collection"]}
			if len(selected.include) == 0 {
				slices.Sort(missing[module])
				for targets := range slices.Chunk(slices.Compact(missing[module]), 256) {
					scope["select"] = targets
					doc.suggest(action, env, scope)
				}
				continue
			}
			doc.suggest(action, env, scope)
		}
	}
	return doc.document(), nil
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

func readChecks(ctx context.Context, db *sql.DB, collection string, sel device.Selector, doc *taskResult, missing map[string][]string) error {
	rows, err := db.QueryContext(ctx, currentMembers+`SELECT r.collection_id,r.module,r.failure,d.device_id,d.name,d.management_address,d.platform,d.site,d.role,d.vendor,d.model,d.labels,p.device_json,
 CASE WHEN ?2 AND p.device_json IS NULL THEN EXISTS (
   SELECT 1 FROM v1_members later JOIN v1_collections c USING(collection_id)
   WHERE later.device_key=r.device_key AND later.collection_id<>r.collection_id
     AND coalesce(nullif(c.finished_at,''),c.started_at)>=coalesce(nullif(r.finished_at,''),r.started_at)
 ) ELSE 0 END,
 f.rule,f.status,f.severity,f.observation_id FROM ranked r JOIN v1_devices d USING(device_key) LEFT JOIN private_members p USING(collection_id,device_key) LEFT JOIN v1_findings f USING(collection_id,device_key)
 WHERE rank=1 ORDER BY d.device_id,r.module,r.device_key,f.rule,f.status,f.severity,f.observation_id`, collection, !sel.Empty() || operator.DeviceAuthorization(ctx) != nil)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var collection, module, failure, mgmt, labels string
		var d device.Device
		var original []byte
		var scopeUnknown bool
		var rule, status, severity, obs sql.NullString
		if err := rows.Scan(&collection, &module, &failure, &d.ID, &d.Name, &mgmt, &d.Platform, &d.Site, &d.Role, &d.Vendor, &d.Model, &labels, &original, &scopeUnknown, &rule, &status, &severity, &obs); err != nil {
			return err
		}
		if scopeUnknown {
			if operator.DeviceAuthorization(ctx) == nil {
				doc.gap("assessment_scope_unverified")
			}
			continue
		}
		d, err = assessmentDevice(d, mgmt, labels, original)
		if err != nil {
			return err
		}
		if !authorizedObservation(ctx, module, original) {
			continue
		}
		if !sel.Match(d) {
			continue
		}
		if !rule.Valid || failure != "" || needsAssessment(status.String) {
			missing[module] = append(missing[module], d.Mgmt.String())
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
	}
	return errors.Join(rows.Err())
}

func assessmentDevice(d device.Device, mgmt, labels string, original []byte) (device.Device, error) {
	if len(original) > 0 {
		var pinned device.Device
		if err := json.Unmarshal(original, &pinned); err != nil {
			return pinned, fmt.Errorf("check: decode collected device: %w", err)
		}
		return pinned, nil
	}
	addr, err := netip.ParseAddr(mgmt)
	if err != nil {
		return d, err
	}
	d.Mgmt = addr
	err = json.Unmarshal([]byte(labels), &d.Labels)
	return d, err
}
