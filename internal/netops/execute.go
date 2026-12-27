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

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/cli/cachecmd"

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
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/recording"
	"github.com/gatework/netops/v2/term"
)

type runResult struct {
	Inventory    []inventoryStatus     `json:"inventory,omitempty"`
	CollectionID string                `json:"collection_id,omitempty"`
	Scripts      []scriptResult        `json:"scripts,omitempty"`
	Freshness    []cache.Freshness     `json:"-"`
	Topology     []topologyObservation `json:"topology,omitempty"`
	Receipts     []cache.Receipt       `json:"receipts,omitempty"`
	Backups      []backup.FileReceipt  `json:"backups,omitempty"`
	Operation    string                `json:"operation"`
	Reason       string                `json:"reason,omitempty"`
	Directory    string                `json:"directory,omitempty"`
	Success      bool                  `json:"success"`
	Targets      []target              `json:"targets"`
	Batch        any                   `json:"batch,omitempty"`
	Artifacts    []artifact            `json:"artifacts,omitempty"`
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
	if action == "run" && (group == "backup" || group == "exec") {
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
	dialer := r.operationDialer(group, o, s, credentials)
	batchStore, err := store.NewBatch(s.Directory, r.Now())
	if err != nil {
		return err
	}
	result.Directory = batchStore.Root()
	if o.localCollection() {
		r.emit("采集目标 %d 台，并发 %d\n", len(devices), min(s.Parallel, len(devices)))
	} else {
		r.emit("开始 %s：%d 台，并发 %d\n", result.Operation, len(devices), s.Parallel)
	}
	err = r.runOperation(ctx, group, action, devices, dialer, s, env, o, scripts, batchStore, &result)
	return r.finish(ctx, o, batchStore, &result, err)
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
	opts := connector.Options{LoginTimeout: s.SSH.LoginTimeout, Registry: vendors.Builtin(), Credentials: credential.Env{Prefix: "NETOPS", Environ: env}, Transport: transport.Retrying{Dialer: tr, Retries: s.SSH.Retries}, Port: s.SSH.Port, Timeout: s.Timeout}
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
func admitCommands(group string, devices []device.Device, scripts map[string][]string, result *runResult) ([]device.Device, error) {
	if group == "exec" {
		for _, dev := range devices {
			drv, err := vendors.Builtin().Lookup(dev.Platform)
			if err != nil {
				return nil, err
			}
			for _, cmd := range scripts[""] {
				if !connector.ReadOnly(drv, cmd) {
					return nil, failure.New(failure.CodeUnsupported, "exec").Because("command_not_readonly")
				}
			}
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
