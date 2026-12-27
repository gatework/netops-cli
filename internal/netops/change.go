package netops

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/journal"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/netops/v2/term"
)

// reviewedPlan is the complete private input to an apply. Source scripts are
// captured at issue time. Only their checksums and command counts enter reports.
type reviewedPlan struct {
	planScope
	Schema int `json:"schema"`
	// Trust material is bound privately and never projected into the public review.
	HostKeys evidence.Digest     `json:"known_hosts_sha256,omitempty"`
	Scripts  map[string][]string `json:"scripts,omitempty"`
}

// Schema 2 binds files relative to the selected environment. Resolve paths
// from the current validated settings only, never by opening plan input.
type planConnection struct {
	Inventory string
	SSH       sshSettings
	HostKeys  evidence.Digest
}

func (s settings) planConnection(ctx context.Context, e bootstrap.Env) (planConnection, error) {
	c := planConnection{Inventory: s.Inventory, SSH: s.SSH}
	if !e.Managed() {
		return c, nil
	}
	base := e.Paths(s.Environment).Dir
	for _, path := range []*string{&c.Inventory, &c.SSH.KnownHosts} {
		if *path == "" {
			continue
		}
		rel, err := filepath.Rel(base, *path)
		if err != nil || !filepath.IsLocal(rel) {
			return c, bootstrap.ErrConfig
		}
		*path = filepath.ToSlash(rel)
	}
	if s.SSH.KnownHosts != "" {
		body, found, err := bootstrap.ReadFile(ctx, s.SSH.KnownHosts, true)
		if err != nil {
			return c, errors.Join(bootstrap.ErrConfig, err)
		}
		if found {
			c.HostKeys = evidence.DigestOf(body)
		}
	}
	return c, nil
}

type planScope struct {
	Kind           string                     `json:"kind"`
	Environment    string                     `json:"environment"`
	Inventory      string                     `json:"inventory,omitempty"`
	SSH            sshSettings                `json:"ssh"`
	Targets        []target                   `json:"targets"`
	Topology       []topologyObservation      `json:"topology,omitempty"`
	Snapshot       string                     `json:"snapshot,omitempty"`
	SavePolicy     int                        `json:"save_policy,omitempty"`
	SaveProcedures map[string]evidence.Digest `json:"save_procedures,omitempty"`
	Baselines      map[string]evidence.Digest `json:"configuration_baselines,omitempty"`
	Parallel       int                        `json:"parallel"`
	Timeout        time.Duration              `json:"timeout"`
	StopAfter      int                        `json:"stop_after_failures"`
	Policy         string                     `json:"success_policy"`
	Save           bool                       `json:"save"`
	Backup         bool                       `json:"backup"`
}

type scriptReview struct {
	Count  int             `json:"commands"`
	Digest evidence.Digest `json:"sha256"`
}

type review struct {
	planScope
	Digest  evidence.Digest         `json:"digest"`
	Scripts map[string]scriptReview `json:"scripts,omitempty"`
}

func (p reviewedPlan) review(id evidence.Digest) review {
	v := review{planScope: p.planScope, Digest: id}
	for platform, cmds := range p.Scripts {
		if len(cmds) == 0 {
			continue
		}
		if v.Scripts == nil {
			v.Scripts = map[string]scriptReview{}
		}
		v.Scripts[platform] = scriptReview{Count: len(cmds), Digest: scriptDigest(cmds)}
	}
	return v
}

func scriptDigest(cmds []string) evidence.Digest {
	b, _ := json.Marshal(cmds)
	return evidence.DigestOf(b)
}

func (p reviewedPlan) devices() []device.Device {
	var ds []device.Device
	for _, row := range p.Targets {
		if row.Status == "ready" {
			ds = append(ds, row.Device)
		}
	}
	return ds
}

func matchesDevice(a, b device.Device) bool {
	return a.ID == b.ID && a.Mgmt == b.Mgmt && a.Name == b.Name && a.Platform == b.Platform && a.Role == b.Role && a.Site == b.Site && a.Vendor == b.Vendor && a.Model == b.Model && a.Version == b.Version && maps.Equal(a.Labels, b.Labels)
}

func (r Runtime) changeRoot(s settings) string {
	if e := r.env(); e.Managed() {
		return e.Paths(s.Environment).Changes()
	}
	return filepath.Join(r.env().ToolDir(s.Environment), "changes")
}

func loadPlan(ctx context.Context, root, ref string) (reviewedPlan, error) {
	var p reviewedPlan
	if !evidence.Digest(ref).Valid() {
		return p, fmt.Errorf("%w: 请指定完整计划摘要", ncli.ErrUsage)
	}
	st, err := store.OpenExisting(root)
	if err != nil {
		return p, err
	}
	b, err := st.Read(ctx, "plans/"+ref+".json", 64<<20)
	if err != nil {
		return p, err
	}
	if evidence.DigestOf(b) != evidence.Digest(ref) {
		return p, errors.New("计划内容与审阅摘要不一致")
	}
	if err = json.Unmarshal(b, &p); err != nil {
		return p, err
	}
	if (p.Schema != 1 && p.Schema != 2) || (p.Kind != "topology" && p.Kind != "deploy" && p.Kind != "save") || len(p.devices()) == 0 {
		return p, errors.New("计划内容无效")
	}
	return p, nil
}

func (r Runtime) showChange(c *cobra.Command, o options, ref string) (resultErr error) {
	s, _, err := r.load(c.Context(), o)
	if err != nil {
		return err
	}
	root := r.changeRoot(s)
	if evidence.Digest(ref).Valid() {
		p, err := loadPlan(c.Context(), root, ref)
		if err != nil {
			return err
		}
		if operator.ReviewingChange(c.Context()) {
			return p.managedReview(c.Context(), s.Environment, ref)
		}
		return printReview(c, "show", p.review(evidence.Digest(ref)))
	}
	j, a, err := readAttempt(c.Context(), root, ref)
	if err != nil {
		return err
	}
	defer closeAttempt(j, &resultErr)
	if err = a.lastVerification(c.Context(), root, j); err != nil {
		return err
	}
	return printAttempt(c, "show", a)
}

func (r Runtime) issuePlan(c *cobra.Command, kind string, o options) error {
	ctx := c.Context()
	r.quiet = o.quiet
	r.Out = c.OutOrStdout()
	action := planAction(c, kind)
	o.canonical = "netops.change." + action
	s, credentials, scripts, err := r.prepareCommand(ctx, kind, "plan", &o)
	if err != nil {
		return err
	}
	r.profile = s.profile
	ds, rows, err := r.selectTargets(ctx, kind, "plan", s, credentials, o)
	if err != nil {
		return err
	}
	result := runResult{Operation: "change.plan." + kind, Success: true, Targets: rows}
	ds, err = admitCommands(kind, ds, scripts, &result)
	if err != nil {
		return err
	}
	if len(ds) == 0 {
		return fmt.Errorf("%w: 所选范围暂无设备", ncli.ErrNoData)
	}
	connection, err := s.planConnection(ctx, r.env())
	if err != nil {
		return err
	}
	schema := 1
	if r.env().Managed() {
		schema = 2
	}
	p := reviewedPlan{
		Schema: schema, Kind: kind, Environment: s.Environment,
		Inventory: connection.Inventory, SSH: connection.SSH, HostKeys: connection.HostKeys,
		Parallel: s.Parallel, Timeout: s.Timeout, StopAfter: o.stopAfter, Policy: o.policy,
		Save: o.save, Backup: o.backup, Targets: rows, Snapshot: o.snapshot,
	}
	if kind == "deploy" || kind == "save" {
		if err := prepareScripts(ctx, &p, s, ds, scripts); err != nil {
			return err
		}
	} else {
		d := r.operationDialer(kind, o, s, credentials)
		err = r.topology(ctx, "plan", ds, d, s, o, &result)
		if err != nil || !result.Success {
			return errors.Join(err, r.render(result, o), &exitError{term.ExitError})
		}
		p.Topology = result.Topology
		ready, undecided := reviewTopologyTargets(&result)

		if undecided {
			result.Success = false
			return errors.Join(r.render(result, o), &exitError{term.ExitUndecided})
		}
		if ready == 0 {
			result.Reason = "already_satisfied"
			return r.render(result, o)
		}
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if len(b) > 64<<20 {
		return fmt.Errorf("%w: 计划大于 64 MiB", ncli.ErrUsage)
	}
	id := evidence.DigestOf(b)
	st, err := store.Open(r.changeRoot(s))
	if err != nil {
		return err
	}
	if _, err = st.Write(ctx, "plans/"+string(id)+".json", b); err != nil {
		return err
	}
	if err := environment.IndexChange(ctx, r.env().DatabaseTarget(s.Environment), s.Environment, "netops", string(id), "", ""); err != nil {
		return err
	}
	return printReview(c, action, p.review(id))
}

// Bump when approval or dispatch semantics change, even if the vendor
// procedure remains byte-for-byte identical.
const savePolicyVersion = 1

func prepareScripts(ctx context.Context, p *reviewedPlan, s settings, ds []device.Device, scripts map[string][]string) error {
	if p.Kind == "save" {
		p.Save = true
	} else {
		p.Scripts = scripts
	}
	if p.Save {
		if !evidence.Digest(p.Snapshot).Valid() {
			return fmt.Errorf("%w: 保存配置必须指定 --snapshot", ncli.ErrUsage)
		}
		p.SavePolicy = savePolicyVersion
		p.SaveProcedures = make(map[string]evidence.Digest, len(ds))
		registry := vendors.Builtin()
		for _, dev := range ds {
			drv, err := registry.Lookup(dev.Platform)
			if err != nil {
				return err
			}
			digest, err := connector.SaveDigest(drv)
			if err != nil {
				return err
			}
			p.SaveProcedures[dev.ID] = digest
		}
	}
	if p.Snapshot != "" {
		baselines, err := configurationBaselines(ctx, s, *p)
		if err != nil {
			return err
		}
		p.Baselines = baselines
	}
	return nil
}

func reviewTopologyTargets(result *runResult) (int, bool) {
	ready := 0
	undecided := false
	for _, ob := range result.Topology {
		status := "no_change"
		switch {
		case ob.Audit == nil || len(ob.Audit.Unverified()) > 0:
			status, undecided = "unverified", true
		case ob.Plan != nil:
			status = "ready"
			ready++
		default:
			if _, needed := ob.Audit.Change(); needed {
				status, undecided = "unsupported", true
			}
		}
		updateTarget(result, ob.Device.ID, status, "")
	}
	return ready, undecided
}

func printReview(c *cobra.Command, action string, v review) error {
	if enabled, _ := c.Flags().GetBool("json"); enabled {
		return ncli.WriteResult(c.OutOrStdout(), "netops.change."+action+".v1", v, nil)
	}
	w := c.OutOrStdout()
	if err := term.Printf(w, "计划 %s  %s  环境 %s  并发 %d  保存 %t  备份 %t  停止阈值 %d  策略 %s\n", v.Digest, v.Kind, cmp.Or(v.Environment, "default"), v.Parallel, v.Save, v.Backup, v.StopAfter, v.Policy); err != nil {
		return err
	}
	for _, row := range v.Targets {
		script := v.Scripts[row.Device.Platform]
		if script.Count == 0 {
			script = v.Scripts[""]
		}
		label := ""
		if proc := v.SaveProcedures[row.Device.ID]; proc.Valid() {
			label = fmt.Sprintf("  基线 %s  保存规程 %s", v.Baselines[row.Device.ID], proc)
		}
		if script.Count > 0 {
			label = fmt.Sprintf("  脚本 %d 条 %s", script.Count, script.Digest)
		}
		if err := term.Printf(w, "%s  %s  %s  %s%s\n", term.SingleLine(row.Device.ID), row.Device.Mgmt, row.Device.Platform, row.Status, label); err != nil {
			return err
		}
	}
	for _, ob := range v.Topology {
		if ob.Plan != nil {
			for _, cmd := range ob.Plan.Script.Commands {
				if err := term.Printf(w, "%s  %s\n", term.SingleLine(ob.Device.ID), term.SingleLine(cmd.Display())); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

type verificationReceipt struct {
	Attempt string    `json:"attempt"`
	Plan    string    `json:"plan"`
	Checked time.Time `json:"checked"`
	State   string    `json:"state"`
	Targets []target  `json:"targets"`
}

type attemptSummary struct {
	runResult
	Verification *verificationReceipt `json:"verification,omitempty"`

	ID    string `json:"attempt"`
	Plan  string `json:"plan"`
	State string `json:"state"`
}

func validAttemptID(id string) bool {
	if len(id) != 32 {
		return false
	}
	raw, err := hex.DecodeString(id)
	return err == nil && hex.EncodeToString(raw) == id
}

func readAttempt(ctx context.Context, root, id string) (out *journal.Attempt, summary attemptSummary, err error) {
	var a attemptSummary
	if !validAttemptID(id) {
		return nil, a, fmt.Errorf("%w: 需要 32 位执行 ID", ncli.ErrUsage)
	}
	j, err := journal.OpenAttempt(ctx, root, id)
	if err != nil {
		return nil, a, err
	}
	defer func() {
		if out == nil {
			err = errors.Join(err, j.Close())
		}
	}()
	if !evidence.Digest(j.Plan).Valid() {
		return nil, a, errors.New("执行关联的计划摘要无效")
	}
	st, err := store.OpenExisting(filepath.Join(root, "attempts", id))
	if err != nil {
		return nil, a, err
	}
	err = st.ReadJSON(ctx, "result.json", 64<<20, &a)
	if errors.Is(err, store.ErrNotFound) {
		return j, attemptSummary{ID: id, Plan: j.Plan, State: "incomplete"}, nil
	}
	if err != nil {
		return nil, a, err
	}
	if a.Plan != j.Plan || a.ID != j.ID {
		return nil, a, errors.New("执行回执与计划绑定不一致")
	}
	if _, err = loadPlan(ctx, root, j.Plan); err != nil {
		return nil, a, err
	}
	return j, a, nil
}

func (a *attemptSummary) lastVerification(ctx context.Context, root string, j *journal.Attempt) error {
	st, err := store.OpenExisting(filepath.Join(root, "attempts", j.ID))
	if err != nil {
		return err
	}
	files, err := st.List("verifications")
	if err != nil || len(files) == 0 {
		return err
	}
	var rec verificationReceipt
	if err = st.ReadJSON(ctx, "verifications/"+files[len(files)-1], 64<<20, &rec); err != nil {
		return err
	}
	if rec.Attempt != j.ID || rec.Plan != j.Plan {
		return errors.New("复核回执与执行绑定不一致")
	}
	a.Verification = &rec
	return nil
}

func printAttempt(c *cobra.Command, action string, a attemptSummary) error {
	if enabled, _ := c.Flags().GetBool("json"); enabled {
		return ncli.WriteResult(c.OutOrStdout(), "netops.change."+action+".v1", a, nil)
	}
	if err := term.Printf(c.OutOrStdout(), "执行 %s  计划 %s  状态 %s\n", a.ID, a.Plan, a.State); err != nil {
		return err
	}
	if a.Verification != nil {
		if err := term.Printf(c.OutOrStdout(), "最近复核 %s  %s\n", term.Time(a.Verification.Checked), a.Verification.State); err != nil {
			return err
		}
	}
	for _, t := range a.Targets {
		if err := term.Printf(c.OutOrStdout(), "%s  %s  %s\n", term.SingleLine(t.Device.ID), t.Status, t.Reason); err != nil {
			return err
		}
	}
	return nil
}

// configurationBaselines freezes the imported configuration hash for each device
// about to receive a script. Snapshot contents and member identity are verified.
func configurationBaselines(ctx context.Context, s settings, p reviewedPlan) (map[string]evidence.Digest, error) {
	if s.profile == nil {
		return nil, errors.New("netops: configuration snapshot requires a named environment")
	}
	set, err := snapshot.OpenSetAt(ctx, s.profile.Storage().Snapshots, p.Snapshot)
	if err != nil {
		return nil, err
	}
	if set.Manifest.Environment != s.Environment || set.Manifest.Kind != "configuration" {
		return nil, errors.New("netops: expected a configuration snapshot in the selected environment")
	}
	baselines := make(map[string]evidence.Digest)
	for _, dev := range p.devices() {
		_, m, err := set.ReadConfig(ctx, dev.Mgmt)
		if err != nil {
			return nil, err
		}
		if !matchesDevice(m.Device, dev) || !m.Digest.Valid() {
			return nil, errors.New("netops: configuration snapshot target mismatch")
		}
		baselines[dev.ID] = m.Digest
	}
	return baselines, nil
}

func (p reviewedPlan) managedReview(ctx context.Context, environment, ref string) error {
	if p.Environment != environment {
		return errors.New("netops: managed plan environment mismatch")
	}
	if err := p.validateBaselines(); err != nil {
		return err
	}
	p.Targets = p.participants()
	ds := make([]device.Device, 0, len(p.Targets))
	for _, row := range p.Targets {
		ds = append(ds, row.Device)
	}
	return operator.ReviewChange(ctx, ref, ds, "deploy", p)
}

// participants excludes the inventory rows reported solely to explain a selection.
func (p reviewedPlan) participants() []target {
	var rows []target
	for _, row := range p.Targets {
		if row.Status != "filtered" && row.Status != "sample_limit" {
			rows = append(rows, row)
		}
	}
	return rows
}
