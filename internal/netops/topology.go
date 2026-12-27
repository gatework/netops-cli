package netops

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/gatework/net-connector/profiles"
	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/describe"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/governance"
	"github.com/gatework/netops/v2/lease"
	"github.com/gatework/netops/v2/neighbor"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/rollout"
	"github.com/gatework/netops/v2/store/journal"
)

type topologyResult struct {
	Audit     *describe.Audit     `json:"audit,omitempty"`
	Neighbors []neighbor.Neighbor `json:"neighbors,omitempty"`
	Plan      *change.Envelope    `json:"plan,omitempty"`
}

func readTopology(ctx context.Context, s ops.Session, platform string) (describe.Model, error) {
	p, e := profiles.Description(platform)
	if e != nil {
		return describe.Model{}, failure.New(failure.CodeUnsupported, "topology: profile")
	}
	c, e := s.Collect(ctx, p.Commands(), budget.FromContext(ctx))
	if e != nil {
		return describe.Model{}, e
	}
	return p.FromCapture(ctx, c)
}
func neighborsFrom(ctx context.Context, c capture.Capture, platform string) ([]neighbor.Neighbor, error) {
	p, ok := profiles.Neighbor(platform)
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
func (r Runtime) planDescription(model describe.Model, dev device.Device, policy describe.Policy) (v topologyResult, p *change.Plan[describe.Model], err error) {
	audit, e := policy.Audit(model)
	if e != nil {
		return v, nil, e
	}
	v.Audit = &audit
	v.Neighbors = model.Neighbors
	c, ok := audit.Change()
	if !ok {
		return v, nil, nil
	}
	profile, e := profiles.Description(dev.Platform)
	if e != nil {
		return v, nil, e
	}
	if !profile.Writable() {
		return v, nil, nil
	}
	codec, e := change.NewCodec(describe.Fingerprint, describe.Decoder(profiles.Description))
	if e != nil {
		return v, nil, e
	}
	p, e = codec.NewPlan(change.Meta{ID: dev.ID, Author: "netops", Created: r.Now().UTC()}, dev, model, c)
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
func (r Runtime) topology(ctx context.Context, action string, ds []device.Device, d ops.Dialer, s settings, o options, result *runResult) error {
	policy := describe.Policy{Template: o.description, FullNames: o.fullNames, Lowercase: o.lowercase}
	captures, err := r.topologyEvidence(ctx, action, ds, d, s, o, result)
	if err != nil && (ctx.Err() != nil || len(result.Receipts) == 0) {
		result.Success = false
		for _, rec := range result.Receipts {
			updateTarget(result, rec.Device.ID, "not_started", string(cmp.Or(receiptFailure(rec), failure.Primary(err))))
		}
		return err
	}
	acquisitionErr := err
	confirmed := make(map[string]bool, len(result.Receipts))
	for _, rc := range result.Receipts {
		confirmed[rc.Device.ID] = rc.Identity == cache.IdentityMatched
	}
	rep, err := batch.Run(ctx, ds, batch.Options[topologyResult]{Workers: s.Parallel, Timeout: s.Timeout, Task: func(ctx context.Context, dev device.Device) (v topologyResult, err error) {
		if action == "discover" {
			v.Neighbors, err = neighborsFrom(ctx, captures[dev.Mgmt], dev.Platform)
			return v, err
		}
		if !confirmed[dev.ID] {
			return v, failure.New(failure.CodeIncomplete, "topology: unverified device identity")
		}
		model, err := topologyModel(ctx, dev, captures[dev.Mgmt])
		if err != nil {
			return v, err
		}
		v, _, err = r.planDescription(model, dev, policy)
		return v, err
	}})
	result.Batch = rep.Summary()
	result.Success = !rep.Failed() && err == nil && acquisitionErr == nil
	settleTopologyAnalysis(ctx, result, rep)
	return err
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

func topologyModel(ctx context.Context, dev device.Device, c capture.Capture) (describe.Model, error) {
	profile, err := profiles.Description(dev.Platform)
	if err != nil {
		return describe.Model{}, failure.Wrap(failure.CodeUnsupported, "topology: profile", err)
	}
	model, err := profile.FromCapture(ctx, c)
	if err != nil {
		return model, failure.Wrap(failure.CodeIncomplete, "topology: model", err)
	}
	return model, nil
}

func decodeTopologyPlan(ob topologyObservation) (*change.Plan[describe.Model], error) {
	codec, err := change.NewCodec(describe.Fingerprint, describe.Decoder(profiles.Description))
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(ob.Plan)
	if err != nil {
		return nil, err
	}
	plan, err := codec.Decode(body)
	if err != nil {
		return nil, err
	}
	if !matchesDevice(plan.Target(), ob.Device) || plan.Inverted() {
		return nil, change.ErrInvalid
	}
	return plan, nil
}

func (r Runtime) applyTopology(ctx context.Context, d ops.Dialer, p reviewedPlan, j *journal.Attempt, locks *lease.Manager, result *runResult) error {
	var ps []*change.Plan[describe.Model]
	neighbors := make(map[string]evidence.Digest)
	for _, ob := range p.Topology {
		if ob.Plan == nil {
			continue
		}
		plan, err := decodeTopologyPlan(ob)
		if err != nil {
			return err
		}
		neighbors[ob.Device.ID] = describe.NeighborFingerprint(ob.Neighbors)
		ps = append(ps, plan)
	}
	deployed, e := ops.Deploy(ctx, ops.DeployRequest[describe.Model]{
		Mode:      apply.ModeExecute,
		Authorize: p.authorize(ctx), Reauthorize: p.authorize(ctx),
		Governance: &ops.Governance{Request: governance.Request{Class: governance.ClassNormal}, Policy: governance.Policy{MaxDevices: map[governance.Class]int{governance.ClassNormal: len(ps)}}},
		Plans:      ps,
		Dialer:     d,
		Read: func(ctx context.Context, session ops.Session, p *change.Plan[describe.Model]) (describe.Model, error) {
			model, err := readTopology(ctx, session, p.Target().Platform)
			if err == nil && neighbors[p.Target().ID] != describe.NeighborFingerprint(model.Neighbors) {
				err = change.ErrDrifted
			}
			return model, err
		},
		Journal: func(p *change.Plan[describe.Model]) apply.Journal {
			return j.Execution(p.Meta().ID, p.Target().ID)
		},
		Strategy: rollout.Strategy{WaveSize: p.Parallel},
		Events:   batchEvents[ops.Outcome](r),
		Leases:   locks, Holder: lease.Holder{Tool: "netops", Actor: operator.ManagedActor(ctx), Purpose: j.ID},
	})
	for _, wave := range deployed.Waves {
		for _, o := range wave.Outcomes {
			if o.Record.Sent() {
				r.delivery.Sent(j.ID)
			}
		}
	}
	settleTopology(result, deployed)
	return e
}
func settleTopology(result *runResult, deployed ops.DeployReport) {
	for _, wave := range deployed.Waves {
		for _, outcome := range wave.Outcomes {
			status := "failed"
			if outcome.Succeeded() {
				status = "succeeded"
			} else if outcome.Record.Status == apply.StatusUncertain || outcome.Record.Unconfirmed || outcome.Record.Sent() && len(outcome.Codes) > 0 {
				status = "uncertain"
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
