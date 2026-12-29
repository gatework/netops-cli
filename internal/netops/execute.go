package netops

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gatework/netops/v2/collection"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/cli/cachecmd"

	ncbootstrap "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/terminal"
	"github.com/gatework/net-connector/transport"
	sshtransport "github.com/gatework/net-connector/transport/ssh"
	"github.com/gatework/net-connector/transport/telnet"
	"github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/credential"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/recording"
	"github.com/gatework/netops/v2/term"
)

type runResult struct {
	Concurrency  *bootstrap.ResolvedCollection `json:"concurrency,omitempty"`
	Collections  map[string]string             `json:"collections,omitempty"`
	Components   map[string]any                `json:"components,omitempty"`
	Inventory    []inventoryStatus             `json:"inventory,omitempty"`
	CollectionID string                        `json:"collection_id,omitempty"`
	Scripts      []scriptResult                `json:"scripts,omitempty"`
	Freshness    []cache.Freshness             `json:"-"`
	Topology     []topologyObservation         `json:"topology,omitempty"`
	Receipts     []cache.Receipt               `json:"receipts,omitempty"`
	Backups      []backup.FileReceipt          `json:"backups,omitempty"`
	Operation    string                        `json:"operation"`
	Reason       string                        `json:"reason,omitempty"`
	Directory    string                        `json:"directory,omitempty"`
	Success      bool                          `json:"success"`
	Targets      []target                      `json:"targets"`
	Batch        any                           `json:"batch,omitempty"`
	Artifacts    []artifact                    `json:"artifacts,omitempty"`
}
type artifact struct {
	ObservedAt time.Time `json:"observed_at,omitzero"`
	Device     string    `json:"device"`
	Path       string    `json:"path"`
	Bytes      int       `json:"bytes"`
	SHA256     string    `json:"sha256"`
	Durable    bool      `json:"durable"`
	Kind       string    `json:"kind,omitempty"`
	Purpose    string    `json:"purpose,omitempty"`
}

const (
	configurationArtifact = "configuration"
	commandArtifact       = "command_output"
)

func (r Runtime) execute(ctx context.Context, group, action string, o options, args []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if action == "export" || action == "diff" {
		return r.files(ctx, action, o, args[0])
	}
	if o.directory != "" {
		r.collectionRoot = bootstrap.VersionedDir(bootstrap.ResolvePath(o.directory, ".", r.Home))
	}
	var progressErr error
	r.outputErr = &progressErr
	r.quiet = o.quiet
	s, credentials, scripts, err := r.prepareCommand(ctx, group, action, &o)
	if err != nil {
		return err
	}
	r.profile = s.profile
	if s.profile != nil && s.profile.Paths.Dir != "" && (o.maxAge > 0 || o.automaticAge) {
		policy, _ := s.profile.ResolveCollection("netops", 0)
		runtime := group == "topology" || group == "exec"
		config := group == "backup" || o.kind == "both" || group == "topology" && action == "plan"
		if o.automaticAge {
			o.maxAge = s.profile.AutomaticAge(false, false)
		}
		o.configAge = policy.ReuseAge(o.maxAge, false, true)
		o.runtimeAge = policy.ReuseAge(o.maxAge, true, false)
		o.maxAge = policy.ReuseAge(o.maxAge, runtime, config)
	}
	if o.preview {
		s.Netdisco.CacheMode = string(inventory.CacheOnly)
	}
	if !o.preview && action == "run" && (group == "backup" || group == "exec") {
		r.emit("正在读取采集目标…\n")
	}
	var reports []inventoryStatus
	o.reports = &reports
	devices, rows, err := r.selectTargets(ctx, group, action, s, credentials, o)
	result := runResult{Inventory: reports, Operation: strings.TrimPrefix(o.canonical, "netops."), Targets: rows, Success: err == nil}
	if errors.Is(err, errStaleInventory) {
		result.Reason = "inventory_refresh_failed"
		result.Targets = []target{}
		return errors.Join(r.render(result, o), &exitError{term.ExitError})
	}
	if err != nil {
		return err
	}
	if group == "inventory" {
		return r.render(result, o)
	}
	devices, err = admitCommands(group, devices, scripts, &result)
	if err != nil {
		result.Success = false
		_ = r.render(result, o)
		return err
	}
	if o.localCollection() || group == "exec" || group == "backup" || group == "topology" {
		if err := collection.ValidateTargets(ctx, devices); err != nil {
			return err
		}
	}
	if o.preview {
		return r.previewCollection(ctx, s, o, devices)
	}
	return r.executeTargets(ctx, group, action, o, s, credentials, scripts, devices, result)
}

// executeTargets starts only after target selection and command validation.
// Preview stops before any credential lookup or admission.
func (r Runtime) executeTargets(ctx context.Context, group, action string, o options, s settings, credentials credentialLoader, scripts map[string][]string, devices []device.Device, result runResult) error {
	env, err := o.prepareAccess(group, action, devices, s, credentials)
	if err != nil {
		return err
	}
	if action == "plan" && group != "topology" {
		return r.render(result, o)
	}
	if len(devices) == 0 {
		result.Success = false
		_ = r.render(result, o)
		return &exitError{term.ExitError}
	}
	if s.profile != nil && s.profile.Paths.Dir != "" && o.needsAdmission(group, action) {
		policy, err := o.collectionPolicy(ctx, s, len(devices))
		if err != nil {
			return err
		}
		s.Timeout, s.Parallel = policy.DeviceTimeout, policy.Parallel
		result.Concurrency = &policy
		var limited context.Context
		var finish func()
		if o.localCollection() {
			limited, finish, err = bootstrap.BeginRefresh(ctx, s.profile, "netops", s.Parallel, o.maxAge > 0)
		} else {
			limited, finish, err = bootstrap.BeginCollection(ctx, s.profile, "netops", "netops", s.Parallel)
		}
		if err != nil {
			return err
		}
		defer finish()
		ctx = limited
	}
	ctx, batchStore, err := r.startBatch(ctx, &s, o.localCollection(), len(devices), &result)
	if err != nil {
		return err
	}
	dialer := r.operationDialer(group, o, s, credentials)
	err = r.runOperation(ctx, group, action, devices, dialer, s, env, o, scripts, batchStore, &result)
	result.Concurrency.Observe(ctx)
	return r.finish(ctx, o, batchStore, &result, err)
}

func (o options) needsAdmission(group, action string) bool {
	return o.localCollection() || o.collect || group == "backup" && (action == "run" || action == "tftp" || action == "remote") ||
		group == "exec" && action == "run" || group == "topology" && !o.storedTopology(group)
}

func (o options) collectionPolicy(ctx context.Context, s settings, targets int) (bootstrap.ResolvedCollection, error) {
	policy, err := s.profile.ResolveCollection("netops", o.parallel)
	if err != nil {
		return policy, err
	}
	policy.Limit(operator.LimitParallel(ctx, policy.Parallel, policy.ModuleParallel), "caller")
	policy.Limit(targets, "targets")
	return policy, nil
}

func (r Runtime) previewCollection(ctx context.Context, s settings, o options, devices []device.Device) error {
	policy, err := o.collectionPolicy(ctx, s, len(devices))
	if err != nil {
		return err
	}
	dims := []string{"configuration"}
	switch o.kind {
	case "runtime":
		dims = []string{"commands"}
	case "both":
		dims = append(dims, "commands")
	}
	if devices == nil {
		devices = []device.Device{}
	}
	if o.json {
		preview := map[string]any{"kind": o.kind, "targets": devices, "dimensions": dims, "concurrency": policy, "max_age": o.maxAge.String()}
		if o.kind == "both" && s.profile != nil && s.profile.Paths.Dir != "" {
			preview["max_age_by_dimension"] = map[string]string{"configuration": o.configAge.String(), "commands": o.runtimeAge.String()}
		}
		return ncli.WriteResult(r.Out, "netops.collect.preview.v1", preview, nil)
	}
	return term.Printf(r.Out, "设备 %d 台，并发上限 %d，采集维度 %v，复用时效 %s\n", len(devices), policy.Parallel, dims, o.maxAge)
}

// Use one worker count for admission, progress and the actual device batch.
func (r Runtime) startBatch(ctx context.Context, s *settings, collect bool, targets int, result *runResult) (context.Context, *store.Store, error) {
	var err error
	if collect {
		s.Parallel = min(targets, operator.LimitParallel(ctx, s.Parallel, 0))
		if r.ForegroundCollection {
			ctx, err = ncbootstrap.LocalCollection(ctx, s.Parallel)
			if err != nil {
				return nil, nil, err
			}
		}
	}
	batchStore, err := store.NewBatch(s.Directory, r.Now())
	if err != nil {
		return nil, nil, err
	}
	result.Directory = batchStore.Root()
	if collect {
		r.emit("采集目标 %d 台，并发 %d\n", targets, s.Parallel)
	} else {
		r.emit("开始 %s：%d 台，并发 %d\n", result.Operation, targets, s.Parallel)
	}
	return ctx, batchStore, nil
}

// Preflight definite network access before starting a batch. When reuse is
// possible the lazy dialer resolves credentials only after the cache decision.
func (o options) prepareAccess(group, action string, devices []device.Device, s settings, load credentialLoader) (map[string]string, error) {
	var env map[string]string
	transfer := group == "backup" && (o.method == "tftp" || o.method == "remote")
	live := action != "plan" && !o.storedTopology(group) && (transfer || o.maxAge <= 0)
	if len(devices) > 0 && (live || transfer && o.method == "remote") {
		var err error
		env, err = load()
		if err != nil {
			return nil, err
		}
	}
	if transfer {
		if err := validateExports(devices, s, env, o); err != nil {
			return nil, err
		}
	}
	return env, nil
}

func (o options) storedTopology(group string) bool {
	return group == "topology" && !o.acquire
}

func (r Runtime) selectTargets(ctx context.Context, group, action string, s settings, credentials credentialLoader, o options) ([]device.Device, []target, error) {
	query := group == "inventory" || group == "topology"
	if o.storedTopology(group) {
		o.selectionSnapshot = r.topologySnapshot()
	}
	purpose := currentTargets
	if query && !o.acquire {
		purpose = historyOnly
	}
	if action == "plan" {
		purpose = changeTargets
	}
	if query || purpose == changeTargets {
		s.Netdisco.CacheMode = string(inventory.CacheOnly)
		if o.acquire {
			s.Netdisco.CacheMode = string(inventory.CacheRefresh)
		}
	}
	devices, rows, err := r.devices(ctx, s, credentials, o, purpose)
	if o.storedTopology(group) && s.profile == nil && (errors.Is(err, errMissingInventory) || errors.Is(err, inventory.ErrCacheEmpty)) {
		source, readErr := r.snapshotInventory(ctx)
		if readErr != nil {
			return nil, nil, readErr
		}
		r.Source = source
		devices, rows, err = r.devices(ctx, s, credentials, o, purpose)
	}
	if query {
		rows = slices.DeleteFunc(rows, func(t target) bool { return t.Status != "ready" })
	}
	return devices, rows, err
}

func (r Runtime) operationDialer(group string, o options, s settings, credentials credentialLoader) ops.Dialer {
	if o.storedTopology(group) {
		return nil
	}
	if r.Dialer != nil {
		return r.Dialer
	}
	return lazyDialer(sync.OnceValues(func() (ops.Dialer, error) {
		env, err := credentials()
		if err != nil {
			return nil, err
		}
		return r.dialer(s, env, false)
	}))
}

type lazyDialer func() (ops.Dialer, error)

func (load lazyDialer) CheckCredentials(ctx context.Context, d device.Device) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	port, err := load()
	if err != nil {
		return err
	}
	return port.CheckCredentials(ctx, d)
}

func (load lazyDialer) Open(ctx context.Context, d device.Device, fn func(context.Context, ops.Session) error) (error, error) {
	if err := ctx.Err(); err != nil {
		return err, nil
	}
	port, err := load()
	if err != nil {
		return err, nil
	}
	return port.Open(ctx, d, fn)
}

func (r Runtime) runOperation(ctx context.Context, group, action string, devices []device.Device, dialer ops.Dialer, s settings, env map[string]string, o options, scripts map[string][]string, batchStore *store.Store, result *runResult) (err error) {
	switch group {
	case "backup":
		if o.method == "cli" {
			err = r.backup(ctx, devices, dialer, s, o, batchStore, result)
		} else {
			err = r.transfer(ctx, devices, dialer, s, env, o, batchStore, result)
		}
	case "exec":
		if o.kind == "both" {
			return r.collectBoth(ctx, devices, dialer, s, o, scripts[""], batchStore, result)
		}
		err = r.collect(ctx, devices, dialer, s, o, scripts[""], batchStore, result)
	case "topology":
		err = r.topology(ctx, action, devices, dialer, s, o, result)
	}
	return err
}
func (r Runtime) finish(ctx context.Context, o options, batchStore *store.Store, result *runResult, err error) error {
	if r.outputErr != nil {
		err = errors.Join(err, *r.outputErr)
	}
	if o.policy == "strict" {
		for _, row := range result.Targets {
			if row.Status != "succeeded" {
				result.Success = false
			}
		}
	}
	if err != nil || ctx.Err() != nil {
		result.Success = false
	}
	doc := term.Document{Schema: o.canonical + ".v1", Generated: r.Now().UTC(), Result: result, Freshness: result.Freshness}
	persistCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if _, e := batchStore.WriteJSON(persistCtx, "report.json", doc); e != nil {
		result.Success = false
		err = errors.Join(err, e)
	}
	if ctx.Err() != nil && !o.json {
		return errors.Join(ctx.Err(), err)
	}
	if e := r.renderDocument(doc, *result, o); e != nil {
		result.Success = false
		_, persistErr := batchStore.WriteJSON(persistCtx, "report.json", doc)
		return errors.Join(e, persistErr)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	if !result.Success {
		return &exitError{term.ExitError}
	}
	return nil
}
func (r Runtime) render(result runResult, o options) error {
	doc := term.Document{Schema: o.canonical + ".v1", Generated: r.Now().UTC(), Result: result, Freshness: result.Freshness}
	return r.renderDocument(doc, result, o)
}

func (o options) localCollection() bool { return o.canonical == "netops.collect" }

func (r Runtime) renderDocument(doc term.Document, result runResult, o options) error {
	if o.json {
		return term.WriteJSON(r.Out, doc)
	}
	for _, report := range result.Inventory {
		if report.Status == inventory.CacheStale || report.WriteFailed {
			if err := term.Printf(r.Out, "清单缓存 %s，采集时间 %s，写入失败 %t\n", report.Status, term.Time(report.FetchedAt), report.WriteFailed); err != nil {
				return err
			}
		}
	}
	if result.Reason == "inventory_refresh_failed" {
		return term.Printf(r.Out, "%s\n", errStaleInventory.Error())
	}
	if strings.HasPrefix(result.Operation, "topology.") && len(result.Targets) == 0 {
		return term.Printf(r.Out, "所选范围暂无设备，请核对 --select 和设备清单。运行态快照可通过 --snapshot 指定。\n")
	}
	if !o.details && o.localCollection() {
		switch {
		case result.Success:
			return term.Printf(r.Out, "%s\n", r.latest())
		case result.Directory != "":
			return term.Printf(r.Out, "采集未全部完成，逐设备报告见 %s\n", filepath.Join(result.Directory, "report.json"))
		default:
			return term.Printf(r.Out, "采集未执行。\n")
		}
	}
	if err := r.renderTopology(result.Topology); err != nil {
		return err
	}
	if !o.localCollection() {
		if err := r.renderObservationTimes(result.Receipts); err != nil {
			return err
		}
	}
	table := term.NewTable("设备", "平台", "状态", "原因")
	messages := term.Chinese()
	messages["ready"], messages["filtered"], messages["sample_limit"], messages["not_started"] = "已选中", "已排除", "抽样排除", "未开始"
	for _, row := range result.Targets {
		table.Add(row.Device.Label(), row.Device.Platform, messages.Text(row.Status), messages.Text(row.Reason))
	}
	if _, err := table.Render(r.Out, 0); err != nil {
		return err
	}
	status := "完成"
	if !result.Success {
		status = "未完成"
	}
	if err := term.Printf(r.Out, "%s：%s\n", result.Operation, status); err != nil {
		return err
	}
	if result.Directory != "" {
		return term.Printf(r.Out, "批次报告 %s\n", filepath.Join(result.Directory, "report.json"))
	}
	return nil
}
func (r Runtime) renderTopology(observations []topologyObservation) error {
	for _, ob := range observations {
		for _, n := range ob.Neighbors {
			if err := term.Printf(r.Out, "%s  %s → %s  %s\n", ob.Device.Label(), n.LocalPort, n.System, n.Port); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r Runtime) renderObservationTimes(receipts []cache.Receipt) error {
	var oldest, newest time.Time
	for _, rec := range receipts {
		for _, dim := range rec.Dimensions {
			t := dim.ObservedAt
			if !t.IsZero() && (t.Before(oldest) || oldest.IsZero()) {
				oldest = t
			}
			if t.After(newest) {
				newest = t
			}
		}
	}
	if newest.IsZero() {
		return nil
	}
	return term.Printf(r.Out, "观测时间 %s 至 %s\n", term.Time(oldest), term.Time(newest))
}

func (r Runtime) dialer(s settings, env map[string]string, disableRecording bool) (ops.Dialer, error) {
	var tr transport.Dialer
	if r.operatorEnvironment != nil && s.SSH.Policy == "replace" {
		return nil, bootstrap.ErrConfig
	}
	if s.SSH.Protocol == "telnet" {
		tr = telnet.New(telnet.Options{})
	} else {
		d, err := sshtransport.New(sshtransport.Options{Timeout: s.SSH.LoginTimeout, KnownHosts: s.SSH.KnownHosts, HostKeys: sshtransport.Policy(s.SSH.Policy), Jump: s.SSH.Jump, Legacy: s.SSH.Legacy})
		if err != nil {
			return nil, err
		}
		tr = d
	}
	opts := connector.Options{LoginTimeout: s.SSH.LoginTimeout, Registry: vendors.Builtin(), Credentials: credential.Env{Prefix: "NETOPS", Environ: env}, Transport: transport.Retrying{Dialer: tr, Retries: s.SSH.Retries}, Port: s.SSH.Port, Timeout: cmp.Or(s.commandTimeout, s.Timeout)}
	if !disableRecording {
		open, err := (recording.Target{Root: r.env().DataRoot(), Home: r.Home}).Recorder(env)
		if err != nil {
			return nil, bootstrap.ErrConfig
		}
		opts.Recorder = terminal.RecordWith(open)
	}
	d, err := connector.NewDialerFromEnv(opts, env)
	if err != nil {
		return nil, err
	}
	return d.Port(), nil
}
func readScripts(ctx context.Context, o options) (map[string][]string, error) {
	out := map[string][]string{"": append([]string{}, o.commands...)}
	read := func(p string) ([]string, error) {
		body, _, e := bootstrap.ReadFile(ctx, p, false)
		if e != nil {
			return nil, errUsage
		}
		var cmds []string
		for line := range strings.SplitSeq(string(body), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if strings.ContainsAny(line, "\r\x00") {
				return nil, errUsage
			}
			cmds = append(cmds, line)
		}
		if len(cmds) == 0 {
			return nil, errUsage
		}
		return cmds, nil
	}
	for _, p := range []string{o.commandsFile, o.script} {
		if p != "" {
			cmds, err := read(p)
			if err != nil {
				return nil, err
			}
			out[""] = append(out[""], cmds...)
		}
	}
	for _, item := range o.scripts {
		platform, file, ok := strings.Cut(item, "=")
		if !ok || platform == "" {
			return nil, errUsage
		}
		if _, e := vendors.Builtin().Lookup(platform); e != nil {
			return nil, errUsage
		}
		if _, exists := out[platform]; exists {
			return nil, errUsage
		}
		cmds, e := read(file)
		if e != nil {
			return nil, e
		}
		out[platform] = cmds
	}
	return out, nil
}
func updateTarget(result *runResult, id, status, reason string) {
	for i := range result.Targets {
		if result.Targets[i].Device.ID == id {
			result.Targets[i].Status = status
			result.Targets[i].Reason = reason
		}
	}
}
func filename(d device.Device, ext string) string {
	if ext == ".txt" {
		return backup.Target(d).File
	}
	return store.Name(d.Name+"-"+d.Mgmt.String()) + ext
}

func (r Runtime) prepareCommand(ctx context.Context, group, action string, o *options) (settings, credentialLoader, map[string][]string, error) {
	var s settings
	scripts, err := readScripts(ctx, *o)
	if err != nil {
		return s, nil, nil, err
	}
	if group == "exec" && len(scripts[""]) == 0 || group == "deploy" && len(scripts) == 1 && len(scripts[""]) == 0 || o.stopAfter < 0 {
		return s, nil, nil, errUsage
	}
	s, path, err := r.load(ctx, *o)
	if err != nil {
		return s, nil, nil, err
	}
	if action == "tftp" || action == "remote" {
		o.method = action
	}
	if !slices.Contains([]string{"cli", "tftp", "remote"}, o.method) || !slices.Contains([]string{"strict", "selected", "verified"}, o.policy) || o.policy == "verified" && o.method != "tftp" {
		return s, nil, nil, errUsage
	}
	if group == "topology" {
		if err := r.resolveTopologySource(ctx, s, o); err != nil {
			return s, nil, nil, err
		}
	}
	return s, r.commandCredentials(ctx, s, path, *o), scripts, nil
}

func (r Runtime) commandCredentials(ctx context.Context, s settings, path string, o options) credentialLoader {
	env := r.env()
	if s.profile != nil && !env.SkipCredentialDiscovery(o.noSettings) {
		o.envFile = cmp.Or(o.envFile, s.profile.EnvFile)
	}
	return sync.OnceValues(func() (map[string]string, error) {
		return r.loadCredentials(ctx, path, o.envFile)
	})
}
func (r Runtime) resolveTopologySource(ctx context.Context, s settings, o *options) error {
	if !o.acquire {
		o.snapshot = cmp.Or(o.snapshot, s.Snapshot)
	}
	if o.snapshot == "" {
		return nil
	}
	set, err := cachecmd.Pinned(ctx, r.env(), o.environment, s.Environment, o.snapshot)
	if err != nil {
		return err
	}
	if set.Manifest.Kind != "runtime" {
		return fmt.Errorf("%w: 拓扑需要运行回显快照", ncli.ErrUsage)
	}
	o.fixed = set
	return nil
}

// A single command list is shared by every selected device. Validate each
// platform once and report failures before admitting any member of the batch.
func validateReadCommands(devices []device.Device, commands []string, result *runResult) error {
	reasons := make(map[string]string)
	var first error
	for _, d := range devices {
		if _, seen := reasons[d.Platform]; seen {
			continue
		}
		reasons[d.Platform] = ""
		drv, err := vendors.Builtin().Lookup(d.Platform)
		if err != nil {
			reasons[d.Platform] = "unsupported_platform"
		} else {
			for _, cmd := range commands {
				if !connector.ReadOnly(drv, cmd) {
					reasons[d.Platform] = "command_not_readonly"
					err = failure.New(failure.CodeUnsupported, "exec").Because("command_not_readonly")
					break
				}
			}
		}
		if first == nil {
			first = err
		}
	}
	if first != nil {
		result.Reason = "command_rejected"
		for i := range result.Targets {
			row := &result.Targets[i]
			if row.Status != "ready" {
				continue
			}
			if why := reasons[row.Device.Platform]; why != "" {
				row.Status, row.Reason = "rejected", why
			} else {
				row.Status, row.Reason = "not_started", "batch_rejected"
			}
		}
	}
	return first
}

func admitCommands(group string, devices []device.Device, scripts map[string][]string, result *runResult) ([]device.Device, error) {
	if group == "exec" {
		if err := validateReadCommands(devices, scripts[""], result); err != nil {
			return nil, err
		}
	}
	if group != "deploy" {
		return devices, nil
	}
	admitted := devices[:0]
	for _, dev := range devices {
		cmds := scriptsFor(scripts, dev.Platform)
		if len(cmds) == 0 {
			updateTarget(result, dev.ID, "no_script", "no_script_for_platform")
		} else {
			admitted = append(admitted, dev)
		}
	}
	if len(admitted) == 0 {
		result.Success = false
		return nil, &exitError{term.ExitError}
	}
	return admitted, nil
}
func scriptsFor(scripts map[string][]string, platform string) []string {
	if cmds, ok := scripts[platform]; ok {
		return cmds
	}
	return scripts[""]
}
func (r Runtime) emit(format string, args ...any) {
	if r.quiet {
		return
	}
	if err := term.Printf(r.Err, format, args...); err != nil && r.outputErr != nil && *r.outputErr == nil {
		*r.outputErr = err
	}
}
func batchEvents[T any](r Runtime) batch.Events[T] {
	return batch.Events[T]{Started: func(dev device.Device) { r.emit("处理中：%s\n", dev.Label()) }, Finished: func(result batch.Result[T]) { r.emit("%s：%s\n", result.Device.Label(), string(result.State)) }}
}
