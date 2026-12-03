package suite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/gatework/netops/bootstrap"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	store "github.com/gatework/netops/store/environment"
)

// database resolves the same environment used by the professional CLIs.
func database(ctx context.Context, explicit string) (bootstrap.Env, string, string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return bootstrap.Env{}, "", "", err
	}
	env := bootstrap.Env{App: "netops", Home: home, Environ: bootstrap.Environ(os.Environ())}
	name, _, _, err := env.SuiteProfile(ctx, explicit, "")
	if err != nil {
		return env, "", "", err
	}
	path, err := store.Path(env.DataRoot(), name)
	return env, name, path, err
}

const currentMembers = `WITH ranked AS (
 SELECT m.*, c.module,c.finished_at,row_number() over (
  PARTITION BY c.module,m.device_key ORDER BY julianday(c.finished_at) DESC,c.finished_at DESC,c.collection_id DESC
 ) AS rank FROM v1_members m JOIN v1_collections c USING(collection_id)
 WHERE (?1='' OR c.collection_id=?1)
) `

func check(ctx context.Context, in input) (input, error) {
	include, err := conditions(in["select"])
	if err != nil {
		return nil, err
	}
	exclude, err := conditions(in["exclude"])
	if err != nil {
		return nil, err
	}
	sel, err := device.ParseSelection(include, exclude)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ncli.ErrUsage, err)
	}
	_, env, path, err := database(ctx, property(in, "environment"))
	if err != nil {
		return nil, err
	}
	doc, err := pagedOutcome("check", in)
	if err != nil {
		return nil, err
	}
	incomplete := false
	err = store.Read(ctx, path, func(db *sql.DB) error {
		var e error
		incomplete, e = readChecks(ctx, db, property(in, "collection"), sel, doc)
		return e
	})
	if errors.Is(err, fs.ErrNotExist) {
		doc.gap("environment_missing", env)
		return doc.document(), nil
	}
	if err != nil {
		return nil, err
	}
	if incomplete || doc.total == 0 {
		doc.gap("assessment_unavailable", env)
	}
	return doc.document(), nil
}

func safeField(v any) string {
	if v == nil {
		return ""
	}
	return strings.ToValidUTF8(fmt.Sprint(v), "�")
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

func readChecks(ctx context.Context, db *sql.DB, collection string, sel device.Selector, doc *taskResult) (bool, error) {
	incomplete := false
	rows, err := db.QueryContext(ctx, currentMembers+`SELECT r.collection_id,r.module,r.failure,d.device_id,d.name,d.management_address,d.platform,d.site,d.role,d.vendor,d.model,d.labels,
 f.rule,f.status,f.severity,f.observation_id FROM ranked r JOIN v1_devices d USING(device_key) LEFT JOIN v1_findings f USING(collection_id,device_key)
 WHERE rank=1 ORDER BY d.device_id,r.module,r.device_key,f.rule,f.status,f.severity,f.observation_id`, collection)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var collection, module, failure, mgmt, labels string
		var d device.Device
		var rule, status, severity, obs sql.NullString
		if err := rows.Scan(&collection, &module, &failure, &d.ID, &d.Name, &mgmt, &d.Platform, &d.Site, &d.Role, &d.Vendor, &d.Model, &labels, &rule, &status, &severity, &obs); err != nil {
			return false, err
		}
		d.Mgmt, err = netip.ParseAddr(mgmt)
		if err != nil {
			return false, err
		}
		if err = json.Unmarshal([]byte(labels), &d.Labels); err != nil {
			return false, err
		}
		if !sel.Match(d) {
			continue
		}
		if !rule.Valid || failure != "" || slices.Contains([]string{"unassessed", "incomplete", "error", "partial", "unsupported", "failed", "not_requested", "skipped", "unknown", "unverified"}, status.String) {
			incomplete = true
		}
		if status.String == "fail" || status.String == "findings" {
			doc.status = "findings"
		}
		state := status.String
		if state == "" {
			state = "unassessed"
		}
		doc.addRow(input{"collection_id": collection, "module": module, "device_id": d.ID, "status": state, "rule": rule.String, "severity": severity.String, "observation_id": obs.String, "failure": failure}, collection, obs.String)
	}
	return incomplete, errors.Join(rows.Err())
}
