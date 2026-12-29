package netops

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/store/disk"
)

type settings struct {
	Environments   map[string]bootstrap.Environment `yaml:"environments,omitempty" json:"environments,omitempty"`
	profile        *bootstrap.Environment
	commandTimeout time.Duration
	sources        map[string]string
	Environment    string                   `yaml:"environment,omitempty" json:"environment,omitempty"`
	Snapshot       string                   `yaml:"snapshot,omitempty" json:"snapshot,omitempty"`
	Inventory      string                   `yaml:"inventory,omitempty" json:"inventory,omitempty"`
	Netdisco       inventory.NetdiscoConfig `yaml:"netdisco" json:"netdisco"`
	Directory      string                   `yaml:"directory" json:"directory"`
	Parallel       int                      `yaml:"parallel" json:"parallel"`
	Timeout        time.Duration            `yaml:"timeout" json:"timeout"`
	SSH            sshSettings              `yaml:"ssh" json:"ssh"`
	TFTP           transferSettings         `yaml:"tftp" json:"tftp"`
}
type sshSettings struct {
	LoginTimeout time.Duration `yaml:"login_timeout" json:"login_timeout"`
	Protocol     string        `yaml:"protocol" json:"protocol"`
	Port         int           `yaml:"port" json:"port"`
	KnownHosts   string        `yaml:"known_hosts,omitempty" json:"known_hosts,omitempty"`
	Policy       string        `yaml:"host_key_policy" json:"host_key_policy"`
	Jump         string        `yaml:"jump_host,omitempty" json:"jump_host,omitempty"`
	Retries      int           `yaml:"connect_retries" json:"connect_retries"`
	Legacy       bool          `yaml:"legacy_algorithms" json:"legacy_algorithms"`
}
type transferSettings struct {
	Server          string `yaml:"server,omitempty" json:"server,omitempty"`
	Root            string `yaml:"verification_root,omitempty" json:"verification_root,omitempty"`
	Worker          string `yaml:"worker" json:"worker"`
	VRF             string `yaml:"vrf,omitempty" json:"vrf,omitempty"`
	Source          string `yaml:"source_file,omitempty" json:"source_file,omitempty"`
	SourceInterface string `yaml:"source_interface,omitempty" json:"source_interface,omitempty"`
}

func defaults(e bootstrap.Env) settings {
	runs, inventoryCache := filepath.Join(e.DataDir(), "runs"), filepath.Join(e.DataDir(), "inventory")
	if e.Managed() {
		m := e.Paths("")
		runs, inventoryCache = m.Batches(), filepath.Join(m.Cache(), "inventory")
	}
	return settings{Directory: runs, Parallel: 4, Timeout: 2 * time.Minute,
		SSH: sshSettings{Protocol: "ssh", Policy: "strict", Retries: 1}, TFTP: transferSettings{Worker: "/usr/local/bin/tftp-archive"},
		Netdisco: inventory.NetdiscoConfig{DBSSLMode: "verify-full", CacheMode: "prefer", CacheTTL: 72 * time.Hour, CacheDirectory: inventoryCache}}
}
func (s settings) validate() error {
	if s.Snapshot != "" && !evidence.Digest(s.Snapshot).Valid() {
		return bootstrap.FieldError("snapshot")
	}
	if strings.Contains(s.TFTP.Root, "://") && !strings.HasPrefix(s.TFTP.Root, "ssh://") {
		return bootstrap.FieldError("tftp.verification_root")
	}
	for _, raw := range []string{s.Netdisco.URL, s.TFTP.Root} {
		if strings.Contains(raw, "://") {
			u, e := url.Parse(raw)
			if e != nil || u.User != nil && u.Scheme != "ssh" || u.RawQuery != "" || u.Fragment != "" {
				return bootstrap.ErrConfig
			}
			if u.User != nil {
				if _, has := u.User.Password(); has {
					return bootstrap.ErrConfig
				}
			}
		}
	}

	if s.Parallel < 1 || s.Parallel > 500 || s.Timeout <= 0 || s.Directory == "" || s.SSH.Policy == "" {
		return bootstrap.ErrConfig
	}
	if s.SSH.Protocol != "ssh" && s.SSH.Protocol != "telnet" {
		return bootstrap.ErrConfig
	}
	return (bootstrap.SSHSettings{HostKeyPolicy: s.SSH.Policy, KnownHosts: s.SSH.KnownHosts, Port: s.SSH.Port, LoginTimeout: s.SSH.LoginTimeout, CommandTimeout: s.Timeout, ConnectRetries: s.SSH.Retries}).Validate()
}
func (r Runtime) env() bootstrap.Env {
	return bootstrap.Env{App: "netops", Home: r.Home, Environ: r.Environ}
}
func (r Runtime) load(ctx context.Context, o options) (settings, string, error) {
	e := r.env()
	document, err := e.ReadSettings(ctx, o.config, o.noSettings)
	if err != nil {
		return settings{}, "", errors.Join(bootstrap.ErrConfig, err)
	}
	return r.loadDocument(ctx, o, document)
}
func (r Runtime) readProfile(ctx context.Context, o options, configured string, doc bootstrap.SettingsFile) (*bootstrap.Environment, error) {
	if r.operatorEnvironment != nil && o.environment != "" && o.environment != cmp.Or(*r.operatorEnvironment, "default") {
		return nil, bootstrap.ErrConfig
	}
	if !r.env().Managed() && o.noSettings && o.environment == "" && r.operatorEnvironment == nil {
		return nil, ctx.Err()
	}
	env := r.env()
	standalone := r.operatorEnvironment != nil && *r.operatorEnvironment == ""
	if standalone && env.ConfigDir() == "" {
		return nil, ctx.Err()
	}
	profile, err := env.ReadEnvironmentFrom(ctx, o.environment, configured, doc)
	if standalone && errors.Is(err, fs.ErrNotExist) {
		// The standalone endpoint still pins the default namespace when the
		// shared settings document selects a different environment later.
		err = nil
	}
	return profile, err
}
func (r Runtime) loadDocument(ctx context.Context, o options, document bootstrap.SettingsFile) (settings, string, error) {
	e := r.env()
	s := defaults(e)
	path := document.Path
	// Reject the entire local document before resolving external profiles.
	// Apply it over the selected profile below, preserving explicit zero values.
	var configured settings
	if err := bootstrap.DecodeYAML(document.Body, &configured); err != nil {
		return s, path, bootstrap.ErrConfig
	}
	if e.Managed() && (e.Environ["NETOPS_PARALLEL"] != "" || e.Environ["NETOPS_TIMEOUT"] != "" || e.Environ["NETOPS_LOGIN_TIMEOUT"] != "" || o.directory != "" || configured.Directory != "" || configured.Netdisco.CacheDirectory != "" || e.Environ["NETOPS_DIRECTORY"] != "" || configured.Environment != "" || len(configured.Environments) > 0) {
		return s, path, fmt.Errorf("%w: 使用 gatework.yml 选择环境，托管目录由布局决定", bootstrap.ErrConfig)
	}
	profile, err := r.readProfile(ctx, o, configured.Environment, document)
	if err != nil {
		return s, path, err
	}
	return r.resolveDocument(o, document, configured, profile.WithModuleParallel("netops", configured.Parallel))
}

func (r Runtime) resolveDocument(o options, document bootstrap.SettingsFile, configured settings, profile *bootstrap.Environment) (settings, string, error) {
	e := r.env()
	s := defaults(e)
	path := document.Path
	var err error
	applyProfile(&s, e, profile)
	s.sources = pathSources(configured, profile)
	if err := bootstrap.DecodeYAML(document.Body, &s); err != nil {
		return s, path, bootstrap.ErrConfig
	}
	if r.operatorEnvironment != nil {
		s.Environment = r.Environ["GATEWORK_ENVIRONMENT"]
	}
	for key, dst := range map[string]*string{"NETOPS_DIRECTORY": &s.Directory, "NETOPS_INVENTORY": &s.Inventory, "NETOPS_PROTOCOL": &s.SSH.Protocol, "NETOPS_HOST_KEY_POLICY": &s.SSH.Policy, "NETOPS_KNOWN_HOSTS": &s.SSH.KnownHosts, "NETOPS_JUMP_HOST": &s.SSH.Jump, "ND_URL": &s.Netdisco.URL, "ND_CACHE_NAMESPACE": &s.Netdisco.CacheNamespace, "ND_CACHE_MODE": &s.Netdisco.CacheMode, "NETOPS_TFTP_SERVER": &s.TFTP.Server, "NETOPS_TFTP_ROOT": &s.TFTP.Root} {
		if v, ok := r.Environ[key]; ok {
			*dst = v
			switch key {
			case "NETOPS_TFTP_ROOT":
				s.sources["tftp.verification_root"] = key
			case "NETOPS_DIRECTORY":
				s.sources["directory"] = key
			case "NETOPS_KNOWN_HOSTS":
				s.sources["ssh.known_hosts"] = key
			case "NETOPS_INVENTORY":
				s.sources["inventory"] = key
			}
		}
	}
	if o.parallel != 0 {
		s.Parallel = o.parallel
	} else if v, ok := r.Environ["NETOPS_PARALLEL"]; ok {
		s.Parallel, err = strconv.Atoi(v)
		if err != nil {
			return s, path, bootstrap.ErrConfig
		}
	}
	if v, ok := r.Environ["NETOPS_LOGIN_TIMEOUT"]; ok {
		s.SSH.LoginTimeout, err = time.ParseDuration(v)
		if err != nil {
			return s, path, bootstrap.ErrConfig
		}
	}
	if v, ok := r.Environ["NETOPS_TIMEOUT"]; ok {
		s.Timeout, err = time.ParseDuration(v)
		if err != nil {
			return s, path, bootstrap.ErrConfig
		}
	}
	resolveSettingsPaths(&s, o, r.Home, path)
	if err = validateManagedPaths(e, s); err != nil {
		return s, path, err
	}
	if profile != nil {
		if s.Inventory != "" && filepath.Clean(s.Inventory) != filepath.Clean(profile.Inventory) {
			return s, path, fmt.Errorf("%w: inventory 与所选环境不一致", bootstrap.ErrConfig)
		}
		if profile.Inventory == "" {
			return s, path, bootstrap.ErrConfig
		}
		s.Inventory, s.Environment, s.profile = profile.Inventory, profile.Name, profile
		s.sources["inventory"] = "environment"
	}
	// Validate replace against the explicit trust path before applying the
	// layout default. An empty path must never reach the managed SSH dialer.
	if err = s.validate(); err != nil {
		return s, path, err
	}
	if e.Managed() && s.SSH.KnownHosts == "" {
		s.sources["ssh.known_hosts"] = "default"
	}
	s.SSH.KnownHosts, err = e.ManagedKnownHosts(s.SSH.KnownHosts)
	return s, path, err
}

func resolveSettingsPaths(s *settings, o options, home, path string) {
	base := "."
	if path != "" {
		base = filepath.Dir(path)
	}
	resolve := func(value, field string) string {
		switch s.sources[field] {
		case "NETOPS_INVENTORY", "NETOPS_DIRECTORY", "NETOPS_KNOWN_HOSTS", "NETOPS_TFTP_ROOT", "flag":
			return bootstrap.ResolvePath(value, ".", home)
		case "default", "environment":
			return value
		default:
			return bootstrap.ResolvePath(value, base, home)
		}
	}
	s.SSH.KnownHosts = resolve(s.SSH.KnownHosts, "ssh.known_hosts")
	s.Inventory = resolve(s.Inventory, "inventory")
	if s.sources["directory"] != "default" {
		s.Directory = bootstrap.VersionedDir(resolve(s.Directory, "directory"))
	}
	if s.sources["netdisco.cache_directory"] != "default" {
		s.Netdisco.CacheDirectory = bootstrap.VersionedDir(resolve(s.Netdisco.CacheDirectory, "netdisco.cache_directory"))
	}
	if o.directory != "" {
		s.sources["directory"] = "flag"
		s.Directory = filepath.Join(bootstrap.VersionedDir(bootstrap.ResolvePath(o.directory, ".", home)), "runs")
	}
	if o.inventory != "" {
		s.sources["inventory"] = "flag"
		s.Inventory = bootstrap.ResolvePath(o.inventory, ".", home)
	}
	if o.server != "" {
		s.TFTP.Server = o.server
	}
	if o.root != "" {
		s.TFTP.Root = o.root
		s.sources["tftp.verification_root"] = "flag"
	}
	if !strings.Contains(s.TFTP.Root, "://") {
		s.TFTP.Root = resolve(s.TFTP.Root, "tftp.verification_root")
	}
}

func (r Runtime) loadCredentials(ctx context.Context, path, explicit string) (map[string]string, error) {
	envFile := bootstrap.ResolvePath(explicit, ".", r.Home)
	if e := r.env(); e.Managed() {
		path = e.ConfigPath()
	} else if envFile == "" && path != "" {
		dedicated := strings.TrimSuffix(path, filepath.Ext(path)) + ".env"
		if _, err := os.Lstat(dedicated); !errors.Is(err, fs.ErrNotExist) {
			envFile = dedicated
		}
	}
	env, err := bootstrap.LoadEnv(ctx, envFile, path, r.Environ)
	if err != nil {
		return nil, bootstrap.ErrConfig
	}
	return env, nil
}

func initialize(ctx context.Context, e bootstrap.Env) (string, error) {
	if e.Managed() {
		return initializeLayout(ctx, e)
	}
	path := e.ConfigPath()
	if path == "" {
		return "", bootstrap.ErrConfig
	}
	if err := disk.PrepareDir(filepath.Dir(path)); err != nil {
		return "", err
	}
	body, err := yaml.Marshal(defaults(e))
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if errors.Is(err, fs.ErrExist) {
		return path, nil
	}
	if err != nil {
		return "", err
	}
	_, writeErr := f.Write(body)
	err = errors.Join(writeErr, f.Sync(), f.Close(), disk.SyncDir(filepath.Dir(path)))
	if err != nil {
		return "", fmt.Errorf("initialize: %w", err)
	}
	return path, ctx.Err()
}

func pathSources(configured settings, profile *bootstrap.Environment) map[string]string {
	sources := map[string]string{"directory": "default", "netdisco.cache_directory": "default", "ssh.known_hosts": "default"}
	if profile != nil && profile.SSH.KnownHosts != "" && !profile.KnownHostsDefaulted() {
		sources["ssh.known_hosts"] = "environment"
	}
	if configured.TFTP.Root != "" {
		sources["tftp.verification_root"] = "settings"
	}
	if configured.Inventory != "" {
		sources["inventory"] = "settings"
	}
	if configured.Directory != "" {
		sources["directory"] = "settings"
	}
	if configured.Netdisco.CacheDirectory != "" {
		sources["netdisco.cache_directory"] = "settings"
	}
	if configured.SSH.KnownHosts != "" {
		sources["ssh.known_hosts"] = "settings"
	}
	return sources
}

func validateManagedPaths(e bootstrap.Env, s settings) error {
	if !e.Managed() {
		return nil
	}
	if err := e.CheckConfigPath(s.Inventory); err != nil {
		return err
	}
	if s.Directory != e.Paths("").Batches() || s.Netdisco.CacheDirectory != filepath.Join(e.Paths("").Cache(), "inventory") {
		return bootstrap.ErrConfig
	}
	return e.CheckPath(s.Netdisco.CacheDirectory)
}

func applyProfile(s *settings, e bootstrap.Env, profile *bootstrap.Environment) {
	if profile != nil {
		if !e.Managed() {
			tool := e.ToolDir(profile.Name)
			s.Directory, s.Netdisco.CacheDirectory = filepath.Join(tool, "runs"), filepath.Join(tool, "inventory")
		}
		s.SSH.LoginTimeout = profile.SSH.LoginTimeout
		s.SSH.Port, s.SSH.Jump = profile.SSH.Port, profile.SSH.Jump
		if !profile.KnownHostsDefaulted() {
			s.SSH.KnownHosts = profile.SSH.KnownHosts
		}
		s.SSH.Policy = cmp.Or(profile.SSH.HostKeyPolicy, s.SSH.Policy)
		s.SSH.Legacy, s.SSH.Retries = profile.SSH.Legacy, profile.SSH.ConnectRetries
		s.commandTimeout = profile.SSH.CommandTimeout
		if !e.Managed() {
			s.Timeout = cmp.Or(profile.SSH.CommandTimeout, s.Timeout)
		}
	}

}
