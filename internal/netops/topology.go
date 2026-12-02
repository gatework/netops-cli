package netops

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/describe"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/neighbor"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/rollout"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/journal"
)

type topologyResult struct {
	Audit     *describe.Audit     `json:"audit,omitempty"`
	Neighbors []neighbor.Neighbor `json:"neighbors,omitempty"`
	Plan      *change.Envelope    `json:"plan,omitempty"`
}

// Include neighbor identity: a re-cabled port invalidates its description plan.
func topologyFingerprint(m describe.Model) evidence.Digest {
	h := evidence.NewHasher("netops/topology/v1")
	h.Set("descriptions", []string{string(describe.Fingerprint(m))})
	for i, n := range m.Neighbors {
		h.Set(strconv.Itoa(i), []string{n.LocalPort, n.System, n.Port})
	}
	return h.Sum()
}
func readTopology(ctx context.Context, s ops.Session, platform string) (describe.Model, error) {
	p, e := describe.Lookup(platform)
	if e != nil {
		return describe.Model{}, failure.New(failure.CodeUnsupported, "topology: profile")
	}
	c, e := s.Collect(ctx, p.Commands())
	if e != nil {
		return describe.Model{}, e
	}
	return p.FromCapture(ctx, c)
}
func neighborsFrom(ctx context.Context, c capture.Capture, platform string) ([]neighbor.Neighbor, error) {
	p, ok := neighbor.Lookup(platform)
	if !ok {
		return nil, failure.New(failure.CodeUnsupported, "topology: neighbors")
	}
	output, ok := c.Answer(p.Command)
	if !ok {
		return nil, failure.New(failure.CodeIncomplete, "topology: neighbors")
	}
	lines, e := output.Body(ctx, nil)
	if e != nil {
		return nil, e
	}
	var text strings.Builder
	for _, l := range lines {
		text.WriteString(l.Text)
		text.WriteByte('\n')
	}
	peers, err := p.Parse(text.String())
	if err != nil {
		return nil, failure.Wrap(failure.CodeIncomplete, "topology: neighbors", err)
	}
	return peers, nil
}
func (r Runtime) planDescription(model describe.Model, dev device.Device, policy describe.Policy, st *store.Store) (v topologyResult, p *change.Plan[describe.Model], err error) {
	audit, e := policy.Audit(model)
	if e != nil {
		return v, nil, e
	}
	v.Audit = &audit
	c, ok := audit.Change()
	if !ok {
		return v, nil, nil
	}
	profile, e := describe.Lookup(dev.Platform)
	if e != nil {
		return v, nil, e
	}
	if !profile.Writable() {
		return v, nil, nil
	}
	p, e = change.NewPlan(change.Meta{ID: store.Name(filepath.Base(st.Root()) + "-" + dev.ID), Author: "netops", Created: r.Now().UTC()}, dev, model, c, topologyFingerprint)
	if errors.Is(e, change.ErrSatisfied) {
		return v, nil, nil
	}
	if e != nil {
		return v, nil, failure.Wrap(failure.CodeUnsupported, "topology: change", e)
	}
	env, e := p.Envelope()
	v.Plan = &env
	return v, p, e
}
func (r Runtime) topology(ctx context.Context, action string, ds []device.Device, d ops.Dialer, s settings, o options, st *store.Store, result *runResult) error {
	policy := describe.Policy{Template: o.description, FullNames: o.fullNames, Lowercase: o.lowercase}
	plans := map[string]*change.Plan[describe.Model]{}
	var mu sync.Mutex
	var captures map[netip.Addr]capture.Capture
	if action != "apply" {
		var err error
		captures, err = r.topologyEvidence(ctx, action, ds, d, s, o, result)
		if err != nil {
			result.Success = false
			for _, rec := range result.Receipts {
				updateTarget(result, rec.Device.ID, "not_started", string(cmp.Or(receiptFailure(rec), failure.Primary(err))))
			}
			return err
		}
	}
	var events batch.Events[topologyResult]
	if action == "apply" {
		events = batchEvents[topologyResult](r)
	}
	rep, err := batch.Run(ctx, ds, batch.Options[topologyResult]{Workers: s.Parallel, Timeout: s.Timeout, Events: events, Task: func(ctx context.Context, dev device.Device) (v topologyResult, err error) {
		if action == "discover" {
			v.Neighbors, err = neighborsFrom(ctx, captures[dev.Mgmt], dev.Platform)
			return v, err
		}
		model, err := topologyModel(ctx, dev, d, captures[dev.Mgmt], action == "apply")
		if err != nil {
			return v, err
		}
		v, p, e := r.planDescription(model, dev, policy, st)
		if p != nil {
			mu.Lock()
			plans[dev.ID] = p
			mu.Unlock()
		}
		if action == "apply" && v.Audit != nil {
			profile, profileErr := describe.Lookup(dev.Platform)
			if profileErr != nil || !profile.Writable() {
				return v, failure.New(failure.CodeUnsupported, "topology: read-only profile")
			}
		}
		return v, e
	}, Sink: func(ctx context.Context, x batch.Result[topologyResult]) error {
		_, e := st.WriteJSON(ctx, "topology/"+store.Name(x.Device.ID)+".json", x.Value)
		return e
	}})
	result.Batch = rep.Summary()
	result.Success = !rep.Failed() && err == nil
	settleTopologyAnalysis(ctx, result, rep)
	if action == "apply" {
		for id := range plans {
			updateTarget(result, id, "not_started", "")
		}
	}
	if action != "apply" || !result.Success {
		return err
	}
	return r.applyTopology(ctx, ds, d, s, o, st, plans, result)
}
func settleTopologyAnalysis(ctx context.Context, result *runResult, rep batch.Report[topologyResult]) {
	byDevice := make(map[string]*cache.Receipt, len(result.Receipts))
	for i := range result.Receipts {
		rec := &result.Receipts[i]
		byDevice[rec.Device.ID] = rec
	}
	for _, x := range rep.Results {
		status, code := x.State, failure.Primary(x.Err)
		if status == batch.StateSkipped && ctx.Err() != nil {
			code = failure.CodeCancelled
		}
		if rec := byDevice[x.Device.ID]; rec != nil {
			if readCode := receiptFailure(*rec); readCode != "" {
				status, code = batch.StateFailed, readCode
			} else if code != "" {
				rec.Failure = code
			}
		}
		if status == batch.StateSucceeded {
			result.Topology = append(result.Topology, topologyObservation{Device: x.Device, topologyResult: x.Value})
		} else {
			result.Success = false
		}
		updateTarget(result, x.Device.ID, string(status), string(code))
	}
}

func topologyModel(ctx context.Context, dev device.Device, dialer ops.Dialer, c capture.Capture, apply bool) (describe.Model, error) {
	if apply {
		var model describe.Model
		op, teardown := dialer.Open(ctx, dev, func(ctx context.Context, session ops.Session) error {
			var err error
			model, err = readTopology(ctx, session, dev.Platform)
			return err
		})
		return model, errors.Join(op, teardown)
	}
	profile, err := describe.Lookup(dev.Platform)
	if err != nil {
		return describe.Model{}, failure.Wrap(failure.CodeUnsupported, "topology: profile", err)
	}
	model, err := profile.FromCapture(ctx, c)
	if err != nil {
		return model, failure.Wrap(failure.CodeIncomplete, "topology: model", err)
	}
	return model, nil
}

func (r Runtime) applyTopology(ctx context.Context, ds []device.Device, d ops.Dialer, s settings, o options, st *store.Store, plans map[string]*change.Plan[describe.Model], result *runResult) error {
	j, e := journal.Open(filepath.Join(st.Root(), "journal"), r.Now)
	if e != nil {
		return e
	}
	ps := []*change.Plan[describe.Model]{}
	for _, dev := range ds {
		p := plans[dev.ID]
		if p == nil {
			continue
		}
		env, e := p.Envelope()
		if e != nil {
			return e
		}
		if e = j.SavePlan(ctx, env, "netops"); e != nil {
			return e
		}
		ps = append(ps, p)
		updateTarget(result, dev.ID, "not_started", "")
	}
	if len(ps) == 0 {
		return nil
	}
	deployed, e := ops.Deploy(ctx, ops.DeployRequest[describe.Model]{
		Mode:   apply.ModeExecute,
		Plans:  ps,
		Dialer: d,
		Read: func(ctx context.Context, session ops.Session, p *change.Plan[describe.Model]) (describe.Model, error) {
			return readTopology(ctx, session, p.Target().Platform)
		},
		Journal: func(p *change.Plan[describe.Model]) apply.Journal {
			return j.Execution(p.Meta().ID, p.Target().ID)
		},
		Strategy: rollout.Strategy{WaveSize: s.Parallel},
		Events:   batchEvents[ops.Outcome](r),
		Save:     o.save,
	})
	settleTopology(result, deployed)
	return e
}
func settleTopology(result *runResult, deployed ops.DeployReport) {
	for _, wave := range deployed.Waves {
		for _, outcome := range wave.Outcomes {
			status := "failed"
			if outcome.Succeeded() {
				status = "succeeded"
			}
			reason := string(outcome.Record.Failure)
			if len(outcome.Codes) > 0 {
				reason = string(outcome.Codes[0])
			}
			updateTarget(result, outcome.Device.ID, status, reason)
		}
	}
	for _, dev := range deployed.Pending {
		updateTarget(result, dev.ID, "not_started", "rollout_stopped")
	}
	result.Batch = deployed
	result.Success = deployed.Succeeded()
}
