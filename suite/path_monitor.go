package suite

import (
	"context"
	"time"

	fabric "github.com/gatework/fabric/operator"
	"github.com/gatework/netops/v2/operator"
)

// PathPort is a proven SWTele to Fabric attachment and its observation window.
type PathPort struct {
	Environment, DeviceKey, Management, Interface, Region string
	First, Last, Now, Cutoff                              time.Time
}

// PathMonitor reads only previously stored, authorized port observations.
type PathMonitor func(context.Context, PathPort) (collection, state string)

type pathMonitorKey struct{}

// WithPathMonitor attaches the local replay provider for one managed request.
func WithPathMonitor(ctx context.Context, read PathMonitor) context.Context {
	return context.WithValue(ctx, pathMonitorKey{}, read)
}

// Managed path_sources covers Fabric, SWTele and Wireless. Optional domains
// need a separate, explicit grant. Never treat an absent assistant scope as
// an unrestricted local operator.
func optionalPathSource(ctx context.Context, module string) bool {
	return (!isAssistant(ctx) || operator.DeviceAuthorization(ctx) != nil) && authorizedObservation(ctx, module, nil)
}

func pendingMonitoring(endpoint string) pathImpact {
	return pathImpact{Endpoint: endpoint, Domain: "monitoring", Status: "pending", Reason: "attachment_unverified", Detail: "监控待核，先确认唯一接入点"}
}

func (r *pathReport) monitor(ctx context.Context, edge pathJunction, end fabric.PathEnd, doc *taskResult, ttl time.Duration) pathImpact {
	check := pendingMonitoring(edge.Endpoint)
	read, _ := ctx.Value(pathMonitorKey{}).(PathMonitor)
	if read == nil || operator.DeviceAuthorization(ctx) == nil || r.SWTele == nil {
		check.Reason = "source_unavailable"
		check.Detail = "当前入口未关联监控，请通过已获授权的受管入口核对接口观测"
		return check
	}
	member, unique := r.fabricMember(end.Switch)
	if !unique {
		return check
	}
	location := r.SWTele.Trace.From
	if edge.Endpoint == r.Destination {
		location = r.SWTele.Trace.To
	}
	port, ok := location.Attachment()
	if !ok {
		return check
	}
	first, last := member.FirstObservedAt, member.ObservedAt
	for _, at := range []time.Time{port.ObservedAt, port.RoleObservedAt} {
		if at.Before(first) {
			first = at
		}
		if at.After(last) {
			last = at
		}
	}
	now := doc.generated
	cutoff := now.Add(-ttl)
	if first.Before(cutoff) || last.After(now) || last.Before(first) || last.Sub(first) > joinWindow {
		return check
	}
	check.Reason = "observation_unverified"
	check.Detail = "缺少可核对的同期观测，请确认设备、接口、监控项绑定和采样时间"
	collection, state := read(ctx, PathPort{
		Environment: r.Environment, Region: end.Region, DeviceKey: member.DeviceKey, Management: edge.Device, Interface: edge.Interface,
		First: first, Last: last, Now: now, Cutoff: cutoff,
	})
	if collection == "" {
		return check
	}
	switch state {
	case "observed_up":
		check.Detail = "已核对历史监控与发现记录，双方观测的端口运行状态均为 up"
	case "observed_down":
		check.Detail = "已核对历史监控与发现记录，双方观测的端口运行状态均为 down，与接入证据冲突，须复核"
	case "conflicting_states":
		check.Detail = "同一接口的历史监控与发现记录状态冲突，须复核"
	default:
		return check
	}
	check.Reason = state
	if state == "observed_up" {
		check.Status = "matched"
		check.Reason = ""
	}
	check.Evidence = []string{collection}
	doc.addEvidence(collection)
	return check
}
