package suite

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/operator"
)

type queryOptions struct {
	collection, site, region, vrf string
	vlan, vni, limit, offset      int
}

func (o *queryOptions) bind(cmd *cobra.Command) {
	flags := cmd.Flags()
	flags.IntVar(&o.limit, "limit", defaultQueryRows, "每页行数（1 至 1000）")
	flags.IntVar(&o.offset, "offset", 0, "跳过的结果行数")
	flags.StringVar(&o.collection, "collection", "", "固定采集 ID")
	if cmd.Name() == "locate" {
		flags.StringVar(&o.site, "site", "", "设备所属站点")
		flags.StringVar(&o.region, "region", "", "Fabric 区域")
		flags.StringVar(&o.vrf, "vrf", "", "VRF")
		flags.IntVar(&o.vlan, "vlan", 0, "交换网络 VLAN（1 至 4094）")
		flags.IntVar(&o.vni, "vni", 0, "Fabric VNI")
	}
}

// Bind the actual flags for both native and projected follow-ups.
func bindLocationRoute(op operator.Operation) operator.Operation {
	root := &cobra.Command{Use: "netops"}
	root.PersistentFlags().String("environment", "", "")
	cmd := &cobra.Command{Use: "locate IP或MAC"}
	var opts queryOptions
	opts.bind(cmd)
	root.AddCommand(cmd)
	bound, err := op.WithCommandRoute(cmd, operator.Route{Path: "locate", Action: "locate", Effect: "read", Operands: "target", Flags: "collection site vlan region vrf vni limit offset"})
	if err != nil {
		panic(err)
	}
	return bound
}

// A legacy store can lack either view. Do not migrate a read-only query or
// treat a missing VLAN as an implicit default.
func locationView(ctx context.Context, db *sql.DB) (string, error) {
	var v2, v3 bool
	if err := db.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM sqlite_schema WHERE type='view' AND name='v2_locations'),
		EXISTS(SELECT 1 FROM sqlite_schema WHERE type='view' AND name='v3_locations')`).Scan(&v2, &v3); err != nil {
		return "", fmt.Errorf("locate: read scope support: %w", err)
	}
	switch {
	case !v2:
		return "(SELECT *, NULL AS region, NULL AS vrf, NULL AS vni, NULL AS vlan FROM v1_locations)", nil
	case !v3:
		return "(SELECT *, NULL AS vlan FROM v2_locations)", nil
	default:
		return "v3_locations", nil
	}
}

type switchScope struct {
	site, vrf string
	vlan      int
}

func (f locationFact) switchScope() switchScope {
	return switchScope{f.site, f.scope.vrf, f.vlan}
}

func (s switchScope) conflicts(o switchScope) bool {
	return s.site != "" && o.site != "" && s.site != o.site || s.vrf != "" && o.vrf != "" && s.vrf != o.vrf
}

func (s switchScope) incomplete(o switchScope) bool {
	return s.site == "" || o.site == "" || s.vrf == "" || o.vrf == ""
}

func (q *locationQuery) matchesLocation(subject string, f locationFact) bool {
	if f.vlan < 0 || f.vlan > maxLocationVLAN {
		return false
	}
	if q.vlan != 0 && f.vlan != q.vlan {
		if f.module == "swtele" && f.vlan == 0 {
			q.doc.gapAt("swtele.vlan_unverified", f.id, f.key)
		}
		return false
	}
	filter := q.filter
	// A MAC forwarding table is scoped by VLAN. A preceding ARP binding
	// already matched the requested VRF. Keep that witness on this page.
	if subject != q.target && f.module == "swtele" && f.kind == "mac_forwarding_port" && f.scope.vrf == "" && len(q.switchBindings[subject]) > 0 {
		filter.vrf = ""
	}
	return filter.matches(f.scope)
}

func (q *locationQuery) ambiguous() bool {
	return len(q.domains) > 1 || len(q.switchDomains) > 1
}

// A multi-site match is a choice. Offer only narrower, authorized scopes on
// this page. A current query stays current, and pinned replay stays pinned.
func (q *locationQuery) suggestScopes(environment string) {
	op := queryOperation("locate", "", nil)
	for _, row := range q.doc.rows {
		if row["stale"] != false || property(row, "subject") != q.target {
			continue
		}
		args := q.narrowerScope(environment, row)
		if args == nil {
			continue
		}
		q.doc.addAction(op, args)
		if len(q.doc.next) >= 10 {
			return
		}
	}
}

func (q *locationQuery) narrowerScope(environment string, row input) input {
	args := input{"environment": environment, "target": q.target, "limit": q.doc.limit}
	if q.collection != "" {
		args["collection"] = q.collection
	}
	if q.site != "" {
		args["site"] = q.site
	}
	if q.filter.region != "" {
		args["region"] = q.filter.region
	}
	if q.filter.vni != 0 {
		args["vni"] = q.filter.vni
	}
	vrf := property(row, "vrf")
	switch property(row, "module") {
	case "swtele":
		site := property(row, "site")
		vlan, _ := row["vlan"].(int)
		if len(q.switchDomains) < 2 || !q.switchDomains[switchScope{site, vrf, vlan}] || (site == q.site && vrf == q.filter.vrf && vlan == q.vlan) {
			return nil
		}
		if vlan != 0 {
			args["vlan"] = vlan
		}
		if site != "" {
			args["site"] = site
		}
	case "fabric":
		region := property(row, "region")
		vni, _ := row["vni"].(int)
		scope := locationScope{region, vrf, vni}
		if len(q.domains) < 2 || !q.domains[scope] || !q.filter.matches(scope) {
			return nil
		}
		args["region"], args["vni"] = region, vni
	default:
		return nil
	}
	if vrf != "" {
		args["vrf"] = vrf
	}
	return args
}

func locationIssue(code string) string {
	switch code {
	case "scope_ambiguous":
		return "同一地址匹配多个转发域。请选择站点（--site）、VLAN（--vlan）或区域、VRF 和 VNI 后重查。"
	case "mac_binding_conflict":
		return "地址对应多个 MAC，请先核实终端身份。"
	case "forwarding_evidence_missing":
		return "没有同范围、同批次的转发表证据，不能确认接入口。"
	case "swtele.vlan_conflict":
		return "地址绑定和转发表属于不同 VLAN，未关联端口。"
	case "swtele.vlan_unverified":
		return "缺少 VLAN 见证，不能确认 IP 与端口的关联。"
	case "swtele.scope_conflict":
		return "地址绑定和转发表分属不同站点或 VRF，未关联端口。"
	case "swtele.scope_incomplete":
		return "跨设备证据缺少站点或 VRF，仅列出线索。"
	case "swtele.mixed_collection":
		return "地址绑定和转发表来自不同采集批次，未关联端口。"
	case "swtele.time_unverified":
		return "地址绑定和转发表的观测时间不可比，未关联端口。"
	}
	return explainLocationIssue(code)
}
