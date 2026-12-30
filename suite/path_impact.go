package suite

import (
	"context"
	"database/sql"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/bam-cli/registration"
	fabric "github.com/gatework/fabric/operator"
	store "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele"
)

// pathImpact describes a bounded observation, never an inferred outage.
// Only suggest a follow-up operation visible in the current scope.
type pathImpact struct {
	Reason   string   `json:"reason,omitempty"`
	Decision string   `json:"snapshot_decision,omitempty" jsonschema:"Policy only for the selected snapshot and direction. Does not prove traversal or live reachability."`
	Service  string   `json:"service,omitempty"`
	Endpoint string   `json:"endpoint,omitempty"`
	Domain   string   `json:"domain"`
	Status   string   `json:"status" jsonschema:"matched or pending with respect to the selected observations"`
	Detail   string   `json:"detail"`
	Evidence []string `json:"evidence,omitempty"`
}

func (r *pathReport) assessImpact(ctx context.Context, path string, q pathRequest, doc *taskResult, ttl time.Duration) error {
	if r.Fabric == nil && q.policy.snapshot == "" {
		r.diagnosePath(q, doc)
		return nil
	}
	if r.Fabric != nil {
		r.assessAttachments(ctx, path, q, doc, ttl)
	}
	policy := r.policyImpact(ctx, q, doc.generated)
	if q.policy.snapshot != "" {
		switch policy.Decision {
		case "deny":
			doc.status = "findings"
			doc.gap("firemon.snapshot_denied")
		case "":
			doc.gap("firemon.snapshot_unconfirmed")
		}
	}
	for _, ref := range policy.Evidence {
		doc.addEvidence(ref)
	}
	r.Impact = append(r.Impact, policy)
	r.Impact = append(r.Impact, pathImpact{Domain: "service", Status: "pending", Service: q.policy.service, Reason: "application_unverified", Detail: "业务影响待核，请按源、目的和服务核对业务清单，再核实同一时段的应用请求结果"})
	r.diagnosePath(q, doc)
	return ctx.Err()
}

// A unique wired junction already passed each joinFabric check for this
// endpoint. A failed join on the other endpoint or an incomplete wireless
// branch cannot invalidate it. Keep freshness and provider gaps blocking.
func blocksAttachment(issue input) bool {
	code := property(issue, "code")
	switch code {
	case "fabric.attachment_unverified", "fabric.endpoint_identity_unverified", "swtele.member_identity_unverified", "fabric.member_or_time_unverified", "stale_wireless":
		return false
	}
	return !strings.HasPrefix(code, "wireless.")
}

func (r *pathReport) attachment(address string) (pathJunction, bool) {
	var found pathJunction
	count := 0
	for _, edge := range r.Junctions {
		if edge.Source == "swtele" && edge.Destination == "fabric" && edge.Endpoint == address && len(edge.Evidence) > 0 {
			found = edge
			count++
		}
	}
	return found, count == 1
}

// Do not import current address registrations into a pinned replay. A BAM IP
// by itself is insufficient because VRFs and configurations can reuse it.
func (r *pathReport) registration(ctx context.Context, path, address string, end fabric.PathEnd, now time.Time, ttl time.Duration) (id, reason string) {
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.String() != end.IP || r.SWTele == nil {
		return "", "address_unverified"
	}
	member, unique := r.fabricMember(end.Switch)
	if !unique {
		return "", "attachment_unverified"
	}
	loc := r.SWTele.Trace.From
	if address == r.Destination {
		loc = r.SWTele.Trace.To
	}
	port, ok := loc.Attachment()
	if !ok {
		return "", "attachment_unverified"
	}
	var records []registration.Lookup
	err = store.Read(ctx, path, func(db *sql.DB) error {
		var err error
		records, err = registration.Query(ctx, db, address)
		return err
	})
	if err != nil || len(records) == 0 || len(records[0].Addresses) == 0 {
		return "", "registration_unavailable"
	}
	if len(records) != 1 || len(records[0].Addresses) != 1 {
		return "", "registration_ambiguous"
	}
	record := records[0]
	if record.ObservedAt.After(now) || record.ObservedAt.Before(now.Add(-ttl)) ||
		!contemporaneous(record.ObservedAt, member.FirstObservedAt, member.ObservedAt, port.ObservedAt, port.RoleObservedAt) {
		return "", "time_unverified"
	}
	if record.Addresses[0].Address != ip.String() {
		return "", "address_unverified"
	}
	mac, err := swtele.ParseMAC(record.Addresses[0].MAC)
	if err != nil || mac.IsZero() {
		return "", "mac_unavailable"
	}
	if mac != loc.MAC {
		return "", "registration_mismatch"
	}
	return record.ID, ""
}

func (r *pathReport) assessAttachments(ctx context.Context, path string, q pathRequest, doc *taskResult, ttl time.Duration) {
	blocked := slices.ContainsFunc(doc.issues, blocksAttachment)
	for _, side := range []struct {
		address string
		end     fabric.PathEnd
	}{{q.Source, r.Fabric.Trace.From}, {q.Destination, r.Fabric.Trace.To}} {
		access := pathImpact{Endpoint: side.address, Domain: "attachment", Status: "pending", Reason: "attachment_unverified", Detail: "接入待核，请核对设备、端口、MAC、VLAN、路由域和观测时间"}
		edge, ok := r.attachment(side.address)
		reg := pathImpact{Endpoint: side.address, Domain: "registration", Status: "pending", Reason: "attachment_unverified", Detail: "地址登记待核，先确认唯一接入点"}
		monitor := pendingMonitoring(side.address)
		switch {
		case blocked:
			access.Reason = "incomplete_evidence"
			access.Detail = "接入待核，请先处理采集缺口、设备身份或时效问题"
		case ok:
			access.Status, access.Reason = "matched", ""
			access.Detail = "已在所选批次核对终端接入口 " + edge.Device + " " + edge.Interface
			access.Evidence = edge.Evidence
			if len(q.Pins) == 0 {
				monitor = r.monitor(ctx, edge, side.end, doc, ttl)
				reg = r.addressImpact(ctx, path, q, edge, side.end, doc, ttl)
			}
		}
		if len(q.Pins) > 0 {
			monitor.Reason, reg.Reason = "pinned_replay", "pinned_replay"
			monitor.Detail = "历史重放未引入当前监控记录"
			reg.Detail = "历史重放未引入当前地址登记"
		}
		r.Impact = append(r.Impact, access, reg, monitor)
	}
}

func (r *pathReport) addressImpact(ctx context.Context, path string, q pathRequest, edge pathJunction, end fabric.PathEnd, doc *taskResult, ttl time.Duration) pathImpact {
	reg := pathImpact{Endpoint: edge.Endpoint, Domain: "registration", Status: "pending"}
	switch {
	case !q.Selector.Empty():
		reg.Reason = "device_scope"
		reg.Detail = "地址登记未关联，设备筛选条件无法直接应用于地址登记域"
	case !optionalPathSource(ctx, "bam"):
		reg.Reason = "source_unavailable"
		reg.Detail = "当前查询范围未包含可核对的地址登记"
	default:
		id, reason := r.registration(ctx, path, edge.Endpoint, end, doc.generated, ttl)
		reg.Reason = reason
		switch reason {
		case "":
			reg.Status = "matched"
			reg.Detail = "地址登记与接入观测的 IP 和 MAC 一致"
			reg.Evidence = slices.Concat(edge.Evidence, []string{id})
			doc.addEvidence(id)
		case "time_unverified":
			reg.Detail = "登记和接入观测时段不一致，请核对时间后再关联"
		case "registration_mismatch":
			reg.Detail = "登记 MAC 与接入观测不一致，请先核实地址复用、终端迁移和登记范围"
		case "registration_ambiguous":
			reg.Detail = "登记结果不唯一，请先确认所属地址空间"
		default:
			reg.Detail = "地址登记待核，需提供同一时段可唯一对应的 IP 和 MAC"
		}
	}
	return reg
}
