package suite

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/configuration"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/snapshot"
)

// An explicitly requested policy check is independent of the switching trace.
// The selected archive does not establish that the traffic traverses it.
type policyQuery struct {
	snapshot, service string
	profile           *bootstrap.Environment
}

func (q *pathRequest) parsePolicy(in input) error {
	id, service := property(in, "policy-snapshot"), property(in, "service")
	if id == "" && service == "" {
		return nil
	}
	if !evidence.Digest(id).Valid() {
		return ncli.WithIssue(fmt.Errorf("%w: 请用 --policy-snapshot 指定 64 位小写十六进制快照摘要", ncli.ErrUsage), "policy-snapshot", "invalid_value")
	}
	proto, raw, _ := strings.Cut(service, "/")
	port, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || port == 0 || strconv.FormatUint(port, 10) != raw || (proto != "tcp" && proto != "udp") {
		return ncli.WithIssue(fmt.Errorf("%w: 请用 --service 指定一项服务，如 tcp/443 或 udp/53", ncli.ErrUsage), "service", "invalid_value")
	}
	for _, key := range []string{"source", "destination"} {
		ip, err := netip.ParseAddr(property(in, key))
		if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() || q.Source == q.Destination {
			return ncli.WithIssue(fmt.Errorf("%w: 策略核对需要两个不同的单播 IPv4 地址", ncli.ErrUsage), key, "invalid_value")
		}
	}
	if !q.Selector.Empty() {
		return ncli.WithIssue(fmt.Errorf("%w: 策略快照须完整核对，不能同时限定 --select 或 --exclude", ncli.ErrUsage), "policy-snapshot", "incompatible_flags")
	}
	q.policy = policyQuery{snapshot: id, service: service}
	return nil
}

func (r *pathReport) policyImpact(ctx context.Context, q pathRequest, now time.Time) pathImpact {
	pending := pathImpact{Domain: "policy", Status: "pending", Detail: "访问策略待核，请提供业务方向、协议、端口及对应的策略版本"}
	if !optionalPathSource(ctx, "firemon") {
		return pending
	}
	if q.policy.snapshot == "" {
		pending.Detail += "。取得这些信息后可指定 policy-snapshot 和 service，或用 firemon.search 严格离线复核"
		return pending
	}
	pending.Detail = "访问策略待核，未能从指定快照完整判定该方向与服务，请核对快照、地址归属、路径和规则"
	if q.policy.profile == nil || q.policy.profile.Name != r.Environment || ctx.Err() != nil {
		return pending
	}
	result, ok := q.evaluatePolicy(ctx, now)
	if !ok {
		return pending
	}
	var decision, text string
	switch {
	case result.Status == access.StatusFullMatch && result.Verdict == query.VerdictAllowed:
		decision, text = "allow", "允许"
	case result.Status == access.StatusBlocked && result.Verdict == query.VerdictDenied:
		decision, text = "deny", "拒绝"
	default:
		return pending
	}
	return pathImpact{Domain: "policy", Status: "matched", Decision: decision, Service: q.policy.service, Evidence: []string{q.policy.snapshot},
		Detail: "指定快照按查询时间严格复核，" + q.Source + " → " + q.Destination + " " + q.policy.service + " " + text + "。实际过墙路径与现网策略仍待核"}
}

// Check the complete physical membership before opening configuration bodies.
// Only a fixed, verified Firemon set may supply policy evidence. No latest,
// device collection, external name resolution or design fallback exists here.
func (q *pathRequest) evaluatePolicy(ctx context.Context, now time.Time) (access.Assessment, bool) {
	p := q.policy
	raw, err := snapshot.OpenSetAt(ctx, p.profile.Storage().Snapshots, p.snapshot)
	if err != nil || raw.Manifest.Kind != "configuration" || raw.Manifest.Environment != p.profile.Name || len(raw.Manifest.Members) == 0 {
		return access.Assessment{}, false
	}
	for _, member := range raw.Manifest.Members {
		if _, ok := netconnector.FirewallVendor(member.Device.Platform); !ok || !authorizedDevice(ctx, "firemon", member.Device.Clone()) {
			return access.Assessment{}, false
		}
	}
	set, err := configuration.NewArchive(*p.profile).OpenSnapshotSet(ctx, p.snapshot)
	if err != nil || len(set.Members) != len(raw.Manifest.Members) || len(set.Gaps) != 0 || len(set.Skipped) != 0 || len(set.Inventory.CoverageGaps()) != 0 {
		return access.Assessment{}, false
	}
	service, err := traffic.ParseServiceSet(p.service)
	if err != nil {
		return access.Assessment{}, false
	}
	src, se := netip.ParsePrefix(q.Source + "/32")
	dst, de := netip.ParsePrefix(q.Destination + "/32")
	if se != nil || de != nil || !src.Addr().Is4() || !dst.Addr().Is4() {
		return access.Assessment{}, false
	}
	request := query.Request{Src: traffic.NewAddressSet(src), Dst: traffic.NewAddressSet(dst), Service: service, Strict: true, At: now}
	result, err := access.NewAnalyzer(set.Inventory).Evaluate(ctx, request)
	return result, err == nil && !result.NeedsReview && len(result.CoverageGaps) == 0 && len(result.MissingConfigurations) == 0 && len(result.Firewalls) > 0
}
