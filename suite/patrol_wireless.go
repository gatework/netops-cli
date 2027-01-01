package suite

import (
	"context"
	"slices"
	"time"

	"github.com/gatework/netops/v2/patrol"
	"github.com/gatework/swtele"
	telemetry "github.com/gatework/swtele/operator"
	wireless "github.com/gatework/wireless/operator"
)

// The aggregate invokes Link only after both modules have been admitted.
// It cannot discover or substitute a newer SWTele ledger on its own.
func readWirelessDuty(ctx context.Context, q patrol.Query) (patrol.Report, error) {
	r, err := wireless.ReadPatrol(ctx, q)
	if err != nil || !q.Scheduled || q.After != r.After || len(r.Items) < 2 {
		return r, err
	}
	r.Link = func(ctx context.Context, rounds map[string]patrol.Round, report *patrol.Report) error {
		ac, sw := rounds["wireless"], rounds["swtele"]
		if ac.Collection != q.After || sw.Collection == "" || sw.Job != "swtele.runtime" || sw.Environment != q.Environment || ac.Environment != q.Environment {
			return nil
		}
		return joinDutyUplinks(ctx, report, sw, q.Path, q.Now, telemetry.LocateCollection)
	}
	return r, nil
}

type dutyLocate func(context.Context, telemetry.LocateCollectionRequest) (telemetry.CollectionLocation, error)

// Bound whole-ledger replays. Over budget, no relationship is inferred from a
// partial sample. All radio findings for a MAC share one location read.
func joinDutyUplinks(ctx context.Context, report *patrol.Report, sw patrol.Round, path string, now time.Time, locate dutyLocate) error {
	const maxEndpoints = 8
	items := report.Items
	byMAC := map[string][]*patrol.Item{}
	for i := range items {
		item := &items[i]
		link := item.Correlation
		if link == nil || link.Endpoint == "" || link.Unverified || item.Status != "fail" || item.ObservedAt.IsZero() || item.ObservedAt.After(now) || item.ObservedAt.Sub(sw.Finished).Abs() > 5*time.Minute {
			continue
		}
		byMAC[link.Endpoint] = append(byMAC[link.Endpoint], item)
		if len(byMAC) > maxEndpoints {
			report.Gaps = append(report.Gaps, "uplink_join_budget")
			return ctx.Err()
		}
	}
	if len(byMAC) < 2 {
		return ctx.Err()
	}
	for target, rows := range byMAC {
		if err := ctx.Err(); err != nil {
			return err
		}
		mac, err := swtele.ParseMAC(target)
		if err != nil || mac.IsZero() {
			continue
		}
		loc, err := locate(ctx, telemetry.LocateCollectionRequest{DBPath: path, CollectionID: sw.Collection, Target: target, InspectAccess: true})
		if err != nil || loc.CollectionID != sw.Collection || loc.Location.MAC != mac {
			continue
		}
		for _, item := range rows {
			bindDutyUplink(item, &loc, now)
		}
	}
	return ctx.Err()
}

func bindDutyUplink(item *patrol.Item, loc *telemetry.CollectionLocation, now time.Time) {
	if !loc.AccessChecked || loc.Status != "ok" || len(loc.Issues) != 0 || len(loc.AccessGaps) != 0 ||
		len(loc.Uplinks) != 1 || loc.AccessFDB == "" || loc.AccessPort.ObservationID == "" {
		return
	}
	p := loc.Uplinks[0]
	if p.DeviceKey == "" || p.DeviceKey != loc.AccessPort.DeviceKey || p.ObservationID == "" ||
		len(p.Evidence) < 2 || swtele.InterfaceKey(p.Interface) == "" || p.State != "up" && p.State != "down" {
		return
	}
	first, last := item.ObservedAt, item.ObservedAt
	for _, at := range []time.Time{loc.AccessPort.ObservedAt, p.ObservedAt} {
		if at.Before(first) {
			first = at
		}
		if at.After(last) {
			last = at
		}
	}
	if first.IsZero() || last.After(now) || last.Sub(first) > 5*time.Minute {
		return
	}
	link := item.Correlation
	link.Uplink = p.DeviceKey + "/" + swtele.InterfaceKey(p.Interface)
	link.UplinkEvidence = slices.Concat([]string{loc.AccessFDB, loc.AccessPort.ObservationID}, p.Evidence)
}
