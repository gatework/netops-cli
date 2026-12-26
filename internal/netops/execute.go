package netops

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/cli/cachecmd"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/terminal"
	"github.com/gatework/net-connector/transport"
	sshtransport "github.com/gatework/net-connector/transport/ssh"
	"github.com/gatework/net-connector/transport/telnet"
	"github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/credential"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/inventory"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/backup"
	"github.com/gatework/netops/store/recording"
	"github.com/gatework/netops/term"
)

type runResult struct {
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
	devices, rows, err := r.selectTargets(ctx, group, s, credentials, o)
	result := runResult{Operation: strings.TrimPrefix(o.canonical, "netops."), Targets: rows, Success: err == nil}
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
	dialer, err := r.operationDialer(ctx, group, o, s, env)
	if err != nil {
		return err
	}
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

// prepareAccess resolves credentials only for operations that consume them
// and checks each selected platform's export procedure before the first dial.
func (o options) prepareAccess(group, action string, devices []device.Device, s settings, load credentialLoader) (map[string]string, error) {
	var env map[string]string
	plan := action == "plan" && group != "topology"
	if len(devices) > 0 && !o.storedTopology(group) && (!plan || o.method == "remote") {
		var err error
		env, err = load()
		if err != nil {
			return nil, err
		}
	}
	if group == "backup" && (o.method == "tftp" || o.method == "remote") {
		if err := validateExports(devices, s, env, o); err != nil {
			return nil, err
		}
	}
	return env, nil
}

func (o options) storedTopology(group string) bool {
	return group == "topology" && !o.acquire
}

func (r Runtime) selectTargets(ctx context.Context, group string, s settings, credentials credentialLoader, o options) ([]device.Device, []target, error) {
	query := group == "inventory" || group == "topology"
	if o.storedTopology(group) && s.profile == nil {
		o.selectionSnapshot = r.topologySnapshot()
	}
	if query {
		s.Netdisco.CacheMode = string(inventory.CacheOnly)
		if o.acquire {
			s.Netdisco.CacheMode = string(inventory.CacheRefresh)
		}
	}
	devices, rows, err := r.devices(ctx, s, credentials, o)
	if o.storedTopology(group) && s.profile == nil && (errors.Is(err, errMissingInventory) || errors.Is(err, inventory.ErrCacheEmpty)) {
		source, readErr := r.snapshotInventory(ctx)
		if readErr != nil {
			return nil, nil, readErr
		}
		r.Source = source
		devices, rows, err = r.devices(ctx, s, credentials, o)
	}
	if query {
		rows = slices.DeleteFunc(rows, func(t target) bool { return t.Status != "ready" })
	}
	return devices, rows, err
}

func (r Runtime) operationDialer(ctx context.Context, group string, o options, s settings, env map[string]string) (ops.Dialer, error) {
	if o.storedTopology(group) {
		return nil, nil //nolint:nilnil // stored analysis has no device session
	}
	if group == "backup" && o.save {
		if err := r.confirm(ctx, o); err != nil {
			return nil, err
		}
	}
	if r.Dialer != nil {
		return r.Dialer, nil
	}
	return r.dialer(s, env, false)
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
	if s.SSH.Protocol == "telnet" {
		tr = telnet.New(telnet.Options{})
	} else {
		d, err := sshtransport.New(sshtransport.Options{KnownHosts: s.SSH.KnownHosts, HostKeys: sshtransport.Policy(s.SSH.Policy), Jump: s.SSH.Jump, Legacy: s.SSH.Legacy})
		if err != nil {
			return nil, err
		}
		tr = d
	}
	opts := connector.Options{Registry: vendors.Builtin(), Credentials: credential.Env{Prefix: "NETOPS", Environ: env}, Transport: transport.Retrying{Dialer: tr, Retries: s.SSH.Retries}, Port: s.SSH.Port, Timeout: s.Timeout}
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
	if s.profile != nil && !o.noSettings {
		o.envFile = cmp.Or(o.envFile, s.profile.EnvFile)
	}
	credentials := sync.OnceValues(func() (map[string]string, error) {
		return r.loadCredentials(ctx, path, o.envFile)
	})
	return s, credentials, scripts, nil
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
func (r Runtime) confirm(ctx context.Context, o options) error {
	interactive := false
	if f, ok := r.In.(*os.File); ok {
		info, e := f.Stat()
		interactive = e == nil && info.Mode()&os.ModeCharDevice != 0
	}
	return (term.Prompt{In: r.In, Out: r.Err, Interactive: interactive}).ConfirmContext(ctx, "即将对选中的设备执行变更", "RUN", o.yes)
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
