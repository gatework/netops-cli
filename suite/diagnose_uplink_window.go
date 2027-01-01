package suite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/operator/replay"
	store "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/swtele"
	telemetry "github.com/gatework/swtele/operator"
	ac "github.com/gatework/wireless/operator"
)

// windowUplink checks one verified wireless sample. The caller's Read guards
// both the candidate directory and SWTele's separate, ID-pinned replay.
func (d *Diagnosis) windowUplink(ctx context.Context, db *sql.DB, path string, q pathRequest, station ac.StationDiagnosis, start, end time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	unverified := func(err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil && !errors.Is(err, store.ErrReplayUnavailable) && !errors.Is(err, operator.ErrDenied) {
			return err
		}
		d.gap("wireless.uplink_unverified")
		return nil
	}
	access := operator.DiagnosisAccessFromContext(ctx)
	if operator.DeviceAuthorization(ctx) != nil || !access.StationHistory || d.byAccount && !access.Account ||
		q.SourceVRF != "" || !station.AssociationVerified || len(station.Associations.Candidates) != 1 {
		return unverified(nil)
	}
	c := station.Associations.Candidates[0]
	if len(c.Stations) != 1 || c.Stations[0].MAC.String() != q.Source || c.ObservedAt.IsZero() ||
		c.ObservedAt.Before(start) || !c.ObservedAt.Before(end) {
		return unverified(nil)
	}
	// joinWireless allows exactly five minutes of skew. Intersect its closed
	// interval with the half-open incident window before checking uniqueness.
	if first := c.ObservedAt.Add(-joinWindow); first.After(start) {
		start = first
	}
	if until := c.ObservedAt.Add(joinWindow + time.Nanosecond); until.Before(end) {
		end = until
	}
	sel := sourceSelector(q)
	runs, more, err := store.SelectRuns(ctx, db, "swtele", sel, start, end, 1)
	if err != nil || more || len(runs) != 1 || runs[0].FirstObservedAt.IsZero() {
		return unverified(err)
	}
	run := runs[0]
	l, err := locateWindowUplink(ctx, telemetry.LocateCollectionRequest{
		DBPath: path, CollectionID: run.ID, Target: q.Source, Selector: sel,
	})
	if err != nil || l.Status != "ok" || len(l.Issues) != 0 {
		return unverified(err)
	}
	step, member, ok := matchWindowUplink(station, l, start, end)
	if !ok {
		return unverified(nil)
	}
	if ok, err := uplinkMembersInWindow(ctx, db, l, start, end); err != nil || !ok {
		return unverified(err)
	}
	ref := store.CollectionRef{Environment: d.Environment, Module: run.Module, ID: run.ID}
	pinned, err := store.PinnedMemberInView(ctx, db, ref, member.DeviceKey)
	if err != nil || !liveUplinkProofs(run.ID, member, pinned) {
		return unverified(err)
	}
	d.Collections = append(d.Collections, run.Run)
	d.addRef(run.ID)
	for _, id := range step.Evidence {
		d.addRef(id)
	}
	d.Steps = append(d.Steps, step)
	d.Facts = append(d.Facts, DiagnosticClaim{Code: "swtele.ap_uplink", Evidence: step.Evidence,
		Detail: fmt.Sprintf("核对 %s 的无线关联与 %s 的交换机 MAC 表，终端 MAC、VLAN 和接入口的 AP 邻居相符，仅代表这组采样。",
			c.ObservedAt.Format(time.RFC3339Nano), step.ObservedAt.Format(time.RFC3339Nano))})
	if state, ok := windowAPPort(l, step, pinned, start, end); ok {
		d.Facts = append(d.Facts, state)
	} else {
		d.gap("swtele.ap_port_state_unverified")
	}
	return ctx.Err()
}

// InspectAccess also tightens SWTele's transit classification. If a different
// switch sampled its FDB and neighbor table more than five minutes apart,
// preserve the original attachment check on this exact batch and selector.
// That replay has no independent port witness and can never assert port Up.
func locateWindowUplink(ctx context.Context, req telemetry.LocateCollectionRequest) (telemetry.CollectionLocation, error) {
	req.InspectAccess = true
	l, err := telemetry.LocateCollection(ctx, req)
	if err != nil || len(l.Members) < 2 || len(l.Location.Candidates) == 0 ||
		len(l.Issues) != 1 || l.Issues[0].Code != "endpoint_unconfirmed" {
		return l, err
	}
	for _, p := range l.Location.Candidates {
		if !p.ObservedAt.IsZero() && !p.RoleObservedAt.IsZero() && p.ObservedAt.Sub(p.RoleObservedAt).Abs() > joinWindow {
			req.InspectAccess = false
			return telemetry.LocateCollection(ctx, req)
		}
	}
	return l, nil
}

// AccessPort is the local attachment. MAC-only lookups may lack a gateway
// path even when this port has a verified state. Its clock belongs to the
// interface commands, not the FDB observation in the attachment step.
func windowAPPort(l telemetry.CollectionLocation, step DiagnosticStep, pinned store.VerifiedMember, start, end time.Time) (DiagnosticClaim, bool) {
	p := l.AccessPort
	if !l.AccessChecked || p.State != "up" || p.DeviceKey != step.DeviceKey || l.CollectionID != step.Collection ||
		p.Interface == "" || swtele.InterfaceKey(p.Interface) != swtele.InterfaceKey(step.Interface) || len(p.Evidence) == 0 {
		return DiagnosticClaim{}, false
	}
	r := &pinned.Receipt
	if r.DeviceKey() != p.DeviceKey || !r.Stored || r.Identity != cache.IdentityMatched || r.CloseFailure != "" || r.StorageFailure != "" {
		return DiagnosticClaim{}, false
	}
	commands, _, gap := runtimeProbes(replay.Request{Member: pinned.Member}, swtele.DimInterfaces)
	if gap != "" {
		return DiagnosticClaim{}, false
	}
	w := pinned.Observations(step.Collection, commands)
	if !w.FirstObservedAt.Equal(p.ObservedAt) || w.FirstObservedAt.Before(start) || !w.ObservedAt.Before(end) ||
		!slices.Equal(w.Evidence, p.Evidence) || slices.ContainsFunc(p.Evidence, func(id string) bool { return !slices.Contains(step.Evidence, id) }) {
		return DiagnosticClaim{}, false
	}
	stamp := w.FirstObservedAt.Format(time.RFC3339Nano)
	if !w.ObservedAt.Equal(w.FirstObservedAt) {
		stamp += " 至 " + w.ObservedAt.Format(time.RFC3339Nano)
	}
	return DiagnosticClaim{Code: "swtele.ap_port_up", Evidence: p.Evidence,
		Detail: fmt.Sprintf("AP 接入端口本次采样的运行状态为 Up（采样时间 %s）。", stamp)}, true
}

func matchWindowUplink(station ac.StationDiagnosis, l telemetry.CollectionLocation, start, end time.Time) (DiagnosticStep, telemetry.PathMember, bool) {
	join := pathReport{SWTele: &telemetry.CollectionPath{CollectionID: l.CollectionID, Members: l.Members}}
	if !join.joinWireless(station.Associations, l.Location) {
		return DiagnosticStep{}, telemetry.PathMember{}, false
	}
	port, _ := l.Location.Attachment()
	member, _ := join.switchMember(port.Mgmt)
	c := station.Associations.Candidates[0]
	// A contemporaneous AP registration can still fall outside the caller's
	// half-open incident window or belong to a different connection episode.
	if c.Attachment.ObservedAt.Before(start) || !c.Attachment.ObservedAt.Before(end) ||
		!contemporaneous(c.ObservedAt, c.Attachment.ObservedAt, member.FirstObservedAt, member.ObservedAt) {
		return DiagnosticStep{}, telemetry.PathMember{}, false
	}
	j := join.Junctions[0]
	for _, session := range c.Stations[0].Sessions {
		if session.ObservedAt.Before(start) || !session.ObservedAt.Before(end) ||
			!contemporaneous(session.ObservedAt, member.FirstObservedAt, member.ObservedAt) {
			return DiagnosticStep{}, telemetry.PathMember{}, false
		}
		if !slices.Contains(j.Evidence, session.ObservationID) {
			j.Evidence = append(j.Evidence, session.ObservationID)
		}
	}
	return DiagnosticStep{
		Module: "swtele", Collection: l.CollectionID, DeviceKey: member.DeviceKey,
		Kind: "ap_uplink", Basis: "observed", Code: j.Basis, Interface: port.Interface,
		VLAN: port.VLAN, ObservedAt: port.ObservedAt, Evidence: j.Evidence,
	}, member, true
}

// SelectRuns bounds only matching commands. Replay uses whole members,
// including other ports that can affect uniqueness of the attachment.
func uplinkMembersInWindow(ctx context.Context, db *sql.DB, l telemetry.CollectionLocation, start, end time.Time) (bool, error) {
	refs := make([]store.MemberRef, 0, len(l.Members))
	for _, m := range l.Members {
		if m.FirstObservedAt.Before(start) || !m.ObservedAt.Before(end) {
			return false, nil
		}
		refs = append(refs, store.MemberRef{CollectionID: l.CollectionID, DeviceKey: m.DeviceKey})
	}
	if len(refs) == 1 {
		// The attachment member's receipt is checked with its command proofs.
		return true, nil
	}
	conflicts, err := store.ReadIdentityConflicts(ctx, db, refs)
	return len(conflicts) == 0, err
}

// A fresh observation in another dimension cannot make a cached FDB or
// neighbor table live. Check the exact output positions cited by SWTele.
func liveUplinkProofs(id string, member telemetry.PathMember, pinned store.VerifiedMember) bool {
	if pinned.Receipt.IdentityConflict() {
		return false
	}
	matched := 0
	for i, cmd := range pinned.Proofs {
		if !slices.Contains(member.Evidence, store.ObservationID(id, member.DeviceKey, i)) {
			continue
		}
		if cmd.Source != cache.SourceCollected || cmd.Failure != "" || !cmd.Digest.Valid() || cmd.ObservedAt.IsZero() {
			return false
		}
		matched++
	}
	return matched > 0 && matched == len(member.Evidence)
}
