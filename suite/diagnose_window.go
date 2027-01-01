package suite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"time"

	"github.com/gatework/netops/v2/cache"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	store "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/inspect"
	ac "github.com/gatework/wireless/operator"
)

// DiagnosticWindow counts command observations in [Start,End), never
// minutes of availability or confirmed outages.
type DiagnosticWindow struct {
	ac.StationWindow

	Start       time.Time `json:"start"`
	End         time.Time `json:"end"`
	Controllers int       `json:"controllers"`
	Rounds      int       `json:"rounds"`
}

func (req DiagnoseRequest) hasWindow() bool { return req.Since != "" || req.Until != "" }

func (req DiagnoseRequest) incidentWindow(now time.Time) (DiagnosticWindow, error) {
	if !req.hasWindow() {
		return DiagnosticWindow{}, nil
	}
	invalid := func(field, message string) (DiagnosticWindow, error) {
		return DiagnosticWindow{}, ncli.WithIssue(fmt.Errorf("%w: %s", ncli.ErrUsage, message), field, "constraint")
	}
	switch {
	case req.Since == "":
		return invalid("since", "请用 --since 指定报障起点，例如 --since 30m")
	case len(req.Collections) != 0:
		return invalid("collection", "报障时段与固定批次请分开查询")
	case req.To != "" || req.SourceVRF != "" || req.PolicySnapshot != "" || req.Service != "":
		return invalid("since", "报障时段仅核查无线接入和上联，路径、VRF 和策略请另行诊断")
	}
	end := now.UTC()
	if req.Until != "" {
		stamp, err := time.Parse(time.RFC3339, req.Until)
		if err != nil || stamp.After(now) || stamp.IsZero() || len(req.Until) > 64 {
			return invalid("until", "--until 需要不晚于现在的带时区时间，例如 2026-01-05T10:00:00+08:00")
		}
		end = stamp.UTC()
	}
	start, err := time.Parse(time.RFC3339, req.Since)
	if err != nil {
		span, err := time.ParseDuration(req.Since)
		if err != nil || span <= 0 || len(req.Since) > 64 {
			return invalid("since", "--since 需要正时长或带时区时间，例如 30m 或 2026-01-05T09:00:00+08:00")
		}
		start = end.Add(-span)
	}
	if !start.Before(end) || start.IsZero() || end.Sub(start) > 24*time.Hour {
		return invalid("since", "报障起点须早于终点，范围最长 24 小时")
	}
	return DiagnosticWindow{
		Incomplete: true, Events: []ac.StationWindowEvent{},
		Start: start.UTC(), End: end,
	}, nil
}

// All lookups, including identity resolution and a possible switch join,
// must return from the same store generation. Never return a partial result
// from a read invalidated by a concurrent publication.
func diagnoseWindow(ctx context.Context, d Diagnosis, path string, q pathRequest, account string, targets []device.Device) (Diagnosis, error) {
	if err := ctx.Err(); err != nil {
		return Diagnosis{}, err
	}
	d.Window.Controllers = len(targets)
	if len(targets) == 0 {
		d.stopWindow("wireless.window_inventory_unavailable")
		return d, nil
	}
	initial := *d.Window
	trial := d
	trial.Window = &initial
	err := store.Read(ctx, path, func(db *sql.DB) error {
		return trial.readWindow(ctx, db, path, q, account, targets)
	})
	switch {
	case ctx.Err() != nil:
		return Diagnosis{}, ctx.Err()
	case err == nil:
		return trial, nil
	case errors.Is(err, fs.ErrNotExist):
		d.stopWindow("wireless.window_empty")
	case errors.Is(err, ac.ErrStationWindowLimit):
		d.stopWindow("wireless.window_limit")
	case errors.Is(err, store.ErrGenerationChanged), errors.Is(err, store.ErrReplayUnavailable):
		d.stopWindow("wireless.window_unavailable")
	default:
		return Diagnosis{}, err
	}
	return d, nil
}

func (d *Diagnosis) readWindow(ctx context.Context, db *sql.DB, path string, q pathRequest, account string, targets []device.Device) error {
	w := d.Window
	runs, more, err := store.SelectRuns(ctx, db, "wireless", sourceSelector(q), w.Start, w.End, ac.StationWindowRunLimit)
	if err != nil {
		return err
	}
	if more || len(runs)*len(targets) > ac.StationWindowMemberLimit {
		return ac.ErrStationWindowLimit
	}
	if len(runs) == 0 {
		d.stopWindow("wireless.window_empty")
		return nil
	}
	w.Rounds = len(runs)
	if !slices.ContainsFunc(runs, func(run store.ObservedRun) bool { return !run.ObservedAt.IsZero() }) {
		failed, err := onlyFailedAttempts(ctx, db, targets, runs)
		if err != nil {
			return err
		}
		if failed {
			d.stopWindow("wireless.window_collection_failed")
			return nil
		}
	}
	slices.Reverse(runs)
	ids := make([]string, len(runs))
	for i := range runs {
		ids[i] = runs[i].ID
	}
	req := ac.AssociationRequest{DBPath: path, Subject: q.Source, Selector: sourceSelector(q), Scope: q.controllers[0]}
	reader := inspect.Reader{Path: path, Environment: d.Environment, Devices: targets, Authorize: req.Selector.Match}
	match, reason, err := windowSubject(ctx, &reader, req, account, ids)
	if err != nil {
		return err
	}
	if reason != "" {
		d.stopWindow(reason)
		return nil
	}
	station, err := ac.ReadStationWindow(ctx, ac.StationWindowRequest{DBPath: path, Targets: targets, Selector: req.Selector, MAC: match.mac, Start: w.Start, End: w.End, Runs: ids})
	if err != nil {
		return err
	}
	if station.Incomplete && match.inferred {
		d.stopWindow("wireless.window_incomplete")
		return nil
	}
	if station.Samples == 0 {
		d.stopWindow("wireless.window_no_samples")
		return nil
	}
	// When the same MAC belongs to a different account or address in
	// another round, its movements cannot safely be attributed to this ticket.
	if match.inferred && station.Associations != match.hits {
		d.stopWindow("wireless.window_identity_unverified")
		return nil
	}
	w.StationWindow = station
	q.Source = match.mac.String()
	if d.byAccount {
		d.Target = q.Source
	}
	d.windowClaims(runs, match)
	return d.correlateWindow(ctx, db, path, q, req)
}

// No fresh clock can also mean inherited or conflicting evidence. Call
// this a collection failure only when every selected AC has a failed
// receipt in every round. Do not read command bodies or search older runs.
func onlyFailedAttempts(ctx context.Context, db *sql.DB, targets []device.Device, runs []store.ObservedRun) (bool, error) {
	for _, r := range runs {
		for _, dev := range targets {
			receipt, err := store.ReadReceipt(ctx, db, r.ID, cache.DeviceKey(dev, dev.Labels["view"]))
			if errors.Is(err, sql.ErrNoRows) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
			if receipt.Failure == "" || receipt.IdentityConflict() || receipt.Source != cache.SourceUnavailable {
				return false, nil
			}
		}
	}
	return true, ctx.Err()
}

func (d *Diagnosis) correlateWindow(ctx context.Context, db *sql.DB, path string, q pathRequest, req ac.AssociationRequest) error {
	w := d.Window
	if w.Incomplete || w.Associations == 0 {
		return nil
	}
	anchor := w.anchor()
	if anchor.CollectionID == "" {
		d.windowSession(nil)
		d.gap("wireless.uplink_unverified")
		return nil
	}
	req.Subject, req.CollectionID = q.Source, anchor.CollectionID
	diagnosis, err := ac.DiagnoseStation(ctx, req)
	if err != nil {
		return err
	}
	if !anchorMatches(diagnosis, anchor, q.Source) {
		d.windowSession(nil)
		d.gap("wireless.uplink_unverified")
		return nil
	}
	c := &diagnosis.Associations.Candidates[0]
	d.windowSession(c)
	start, end := w.Start, w.End
	if p := w.Presence; p != nil && p.Missing != nil {
		// A switch poll before a return cannot support the later sample.
		if p.After != nil {
			start = anchor.ObservedAt
		} else {
			end = anchor.ObservedAt.Add(time.Nanosecond)
		}
	}
	return d.windowUplink(ctx, db, path, q, diagnosis, start, end)
}

func anchorMatches(station ac.StationDiagnosis, event ac.StationWindowEvent, subject string) bool {
	if !station.AssociationVerified || len(station.Associations.Candidates) != 1 {
		return false
	}
	c := station.Associations.Candidates[0]
	return station.Associations.CollectionID == event.CollectionID && c.DeviceKey == event.DeviceKey &&
		c.ObservedAt.Equal(event.ObservedAt) && len(c.Stations) == 1 && c.Stations[0].MAC.String() == subject
}

// A complete negative sweep separates two episodes. Check the first
// association on return or the last one before an ongoing absence.
// Otherwise prefer the latest movement over a routine association.
func (w *DiagnosticWindow) anchor() ac.StationWindowEvent {
	if p := w.Presence; p != nil && p.Missing != nil {
		switch p.State {
		case "seen_again", "first_seen":
			return *p.After
		case "absent_after_seen":
			return *p.Before
		default:
			return ac.StationWindowEvent{}
		}
	}
	var last ac.StationWindowEvent
	for _, e := range slices.Backward(w.Events) {
		switch e.Kind {
		case "roam", "inter_ac_roam", "reassoc":
			return e
		case "association":
			if last.CollectionID == "" {
				last = e
			}
		}
	}
	return last
}

func windowMAC(raw string) (wireless.MAC, bool) {
	mac, err := wireless.ParseMAC(raw)
	return mac, err == nil && mac.Unicast() && !mac.IsZero()
}

type windowIdentity struct {
	mac      wireless.MAC
	inferred bool
	hits     int
	evidence []string
}

// Resolve against every selected client table, not just the newest one.
// One IP or account naming two devices must never splice their timelines.
func windowSubject(ctx context.Context, reader *inspect.Reader, req ac.AssociationRequest, account string, ids []string) (windowIdentity, string, error) {
	if mac, ok := windowMAC(req.Subject); ok {
		return windowIdentity{mac: mac}, "", nil
	}
	var out windowIdentity
	out.inferred = true
	for _, id := range ids {
		req.CollectionID = id
		m, reason, err := windowCandidate(ctx, reader, req, account)
		if err != nil || reason != "" {
			return windowIdentity{}, reason, err
		}
		if m.mac.IsZero() {
			continue
		}
		if !out.mac.IsZero() && out.mac != m.mac {
			return windowIdentity{}, "wireless.window_identity_ambiguous", nil
		}
		out.mac, out.evidence = m.mac, m.evidence
		out.hits++
	}
	if out.mac.IsZero() {
		return out, "wireless.window_identity_unverified", nil
	}
	return out, "", nil
}

func windowCandidate(ctx context.Context, reader *inspect.Reader, req ac.AssociationRequest, account string) (windowIdentity, string, error) {
	if account != "" {
		req.Subject = account
		return windowAccount(ctx, req)
	}
	return windowAddress(ctx, reader, req)
}

func windowAccount(ctx context.Context, req ac.AssociationRequest) (windowIdentity, string, error) {
	var none windowIdentity

	m, err := ac.ResolveStationAccount(ctx, req)
	if err != nil {
		return none, "", err
	}
	switch {
	case m.Reason == "ambiguous_account":
		return none, "wireless.window_identity_ambiguous", nil
	case !m.Coverage.Complete:
		return none, "wireless.window_incomplete", nil
	case m.Reason == "account_not_found":
		return none, "", nil
	}
	mac, ok := windowMAC(m.MAC)
	if !ok || m.Reason != "" || len(m.Evidence) == 0 {
		return none, "wireless.window_identity_unverified", nil
	}
	return windowIdentity{mac: mac, evidence: m.Evidence}, "", nil
}

func windowAddress(ctx context.Context, reader *inspect.Reader, req ac.AssociationRequest) (windowIdentity, string, error) {
	var none windowIdentity
	// A missing location index is not a negative IP observation. Reconcile
	// all selected client tables before accepting even a single address hit.
	p, err := reader.Associations(ctx, inspect.Query{CollectionID: req.CollectionID, Target: req.Subject, Limit: 2})
	if err != nil {
		return none, "", err
	}
	if p.Scope.Devices != len(req.Scope.Expected) || len(p.Observations) != p.Scope.Devices {
		return none, "wireless.window_incomplete", nil
	}
	for _, ref := range p.Observations {
		if !req.Scope.Expected[ref.DeviceKey] || ref.ObservedAt.Before(req.Scope.NotBefore) || ref.ObservedAt.After(req.Scope.NotAfter) {
			return none, "wireless.window_incomplete", nil
		}
	}
	if p.Total > 1 {
		return none, "wireless.window_identity_ambiguous", nil
	}
	if len(p.Gaps) != 0 {
		return none, "wireless.window_incomplete", nil
	}
	if p.Total == 0 {
		return none, "", nil
	}
	if len(p.Rows) != 1 || p.Unique == nil || !*p.Unique || len(p.Rows[0].EvidenceRefs) == 0 {
		return none, "wireless.window_identity_unverified", nil
	}
	mac, ok := windowMAC(p.Rows[0].Object.MAC)
	if !ok {
		return none, "wireless.window_identity_unverified", nil
	}
	return windowIdentity{mac: mac, evidence: p.Rows[0].EvidenceRefs}, "", nil
}
