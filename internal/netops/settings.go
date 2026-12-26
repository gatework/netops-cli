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

	"github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/inventory"
	"github.com/gatework/netops/store/disk"
)

type settings struct {
	Environments map[string]bootstrap.Environment `yaml:"environments,omitempty" json:"environments,omitempty"`
	profile      *bootstrap.Environment
	Environment  string                   `yaml:"environment,omitempty" json:"environment,omitempty"`
	Snapshot     string                   `yaml:"snapshot,omitempty" json:"snapshot,omitempty"`
	Inventory    string                   `yaml:"inventory,omitempty" json:"inventory,omitempty"`
	Netdisco     inventory.NetdiscoConfig `yaml:"netdisco" json:"netdisco"`
	Directory    string                   `yaml:"directory" json:"directory"`
	Parallel     int                      `yaml:"parallel" json:"parallel"`
	Timeout      time.Duration            `yaml:"timeout" json:"timeout"`
	SSH          sshSettings              `yaml:"ssh" json:"ssh"`
	TFTP         transferSettings         `yaml:"tftp" json:"tftp"`
}
type sshSettings struct {
	Protocol   string `yaml:"protocol" json:"protocol"`
	Port       int    `yaml:"port" json:"port"`
	KnownHosts string `yaml:"known_hosts,omitempty" json:"known_hosts,omitempty"`
	Policy     string `yaml:"host_key_policy" json:"host_key_policy"`
	Jump       string `yaml:"jump_host,omitempty" json:"jump_host,omitempty"`
	Retries    int    `yaml:"connect_retries" json:"connect_retries"`
	Legacy     bool   `yaml:"legacy_algorithms" json:"legacy_algorithms"`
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
	return settings{Directory: filepath.Join(e.DataDir(), "runs"), Parallel: 4, Timeout: 2 * time.Minute,
		SSH: sshSettings{Protocol: "ssh", Policy: "strict", Retries: 1}, TFTP: transferSettings{Worker: "/usr/local/bin/tftp-archive"},
		Netdisco: inventory.NetdiscoConfig{DBSSLMode: "verify-full", CacheMode: "prefer", CacheTTL: 72 * time.Hour, CacheDirectory: filepath.Join(e.DataDir(), "inventory")}}
}
func (s settings) validate() error {
	if s.Snapshot != "" && !evidence.Digest(s.Snapshot).Valid() {
		return bootstrap.FieldError("snapshot")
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

	if s.Parallel < 1 || s.Parallel > 500 || s.Timeout <= 0 || s.Directory == "" || s.SSH.Retries < 0 || s.SSH.Retries > 5 || s.SSH.Port < 0 || s.SSH.Port > 65535 {
		return bootstrap.ErrConfig
	}
	if s.SSH.Protocol != "ssh" && s.SSH.Protocol != "telnet" {
		return bootstrap.ErrConfig
	}
	if s.SSH.Policy != "strict" && s.SSH.Policy != "accept_new" && s.SSH.Policy != "replace" {
		return bootstrap.ErrConfig
	}
	if s.SSH.Policy == "replace" && s.SSH.KnownHosts == "" {
		return bootstrap.ErrConfig
	}
	return nil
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
func (r Runtime) readProfile(ctx context.Context, explicit, configured string) (*bootstrap.Environment, error) {
	env := r.env()
	standalone := r.operatorEnvironment != nil && *r.operatorEnvironment == ""
	if standalone && env.ConfigDir() == "" {
		return nil, ctx.Err()
	}
	profile, err := env.ReadEnvironment(ctx, explicit, configured)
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
	var configured struct {
		Environment string `yaml:"environment"`
	}
	if err := yaml.Unmarshal(document.Body, &configured); err != nil {
		return s, path, bootstrap.ErrConfig
	}
	profile, err := r.readProfile(ctx, o.environment, configured.Environment)
	if err != nil {
		return s, path, err
	}
	if profile != nil {
		tool := e.ToolDir(profile.Name)
		s.Directory, s.Netdisco.CacheDirectory = filepath.Join(tool, "runs"), filepath.Join(tool, "inventory")
		s.SSH.Port, s.SSH.KnownHosts, s.SSH.Jump = profile.SSH.Port, profile.SSH.KnownHosts, profile.SSH.Jump
		s.SSH.Policy = cmp.Or(profile.SSH.HostKeyPolicy, s.SSH.Policy)
		s.SSH.Legacy, s.SSH.Retries = profile.SSH.Legacy, profile.SSH.ConnectRetries
		s.Timeout = cmp.Or(profile.SSH.CommandTimeout, s.Timeout)
	}
	defaultRuns, defaultInventory := s.Directory, s.Netdisco.CacheDirectory
	if err := bootstrap.DecodeYAML(document.Body, &s); err != nil {
		return s, path, bootstrap.ErrConfig
	}
	if r.operatorEnvironment != nil {
		s.Environment = r.Environ["GATEWORK_ENVIRONMENT"]
	}
	for key, dst := range map[string]*string{"NETOPS_DIRECTORY": &s.Directory, "NETOPS_INVENTORY": &s.Inventory, "NETOPS_PROTOCOL": &s.SSH.Protocol, "NETOPS_HOST_KEY_POLICY": &s.SSH.Policy, "NETOPS_KNOWN_HOSTS": &s.SSH.KnownHosts, "NETOPS_JUMP_HOST": &s.SSH.Jump, "ND_URL": &s.Netdisco.URL, "ND_CACHE_MODE": &s.Netdisco.CacheMode, "NETOPS_TFTP_SERVER": &s.TFTP.Server, "NETOPS_TFTP_ROOT": &s.TFTP.Root} {
		if v, ok := r.Environ[key]; ok {
			*dst = v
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
	if v, ok := r.Environ["NETOPS_TIMEOUT"]; ok {
		s.Timeout, err = time.ParseDuration(v)
		if err != nil {
			return s, path, bootstrap.ErrConfig
		}
	}
	resolveSettingsPaths(&s, o, r.Home, path, defaultRuns, defaultInventory)
	if profile != nil {
		if s.Inventory != "" && filepath.Clean(s.Inventory) != filepath.Clean(profile.Inventory) {
			return s, path, fmt.Errorf("%w: inventory 与所选环境不一致", bootstrap.ErrConfig)
		}
		if profile.Inventory == "" {
			return s, path, bootstrap.ErrConfig
		}
		s.Inventory, s.Environment, s.profile = profile.Inventory, profile.Name, profile
	}
	return s, path, s.validate()
}

func resolveSettingsPaths(s *settings, o options, home, path, defaultRuns, defaultInventory string) {
	base := "."
	if path != "" {
		base = filepath.Dir(path)
	}
	for _, p := range []*string{&s.Directory, &s.Inventory, &s.SSH.KnownHosts, &s.Netdisco.CacheDirectory} {
		*p = bootstrap.ResolvePath(*p, base, home)
	}
	if s.Directory != defaultRuns {
		s.Directory = bootstrap.VersionedDir(s.Directory)
	}
	if s.Netdisco.CacheDirectory != defaultInventory {
		s.Netdisco.CacheDirectory = bootstrap.VersionedDir(s.Netdisco.CacheDirectory)
	}
	if o.directory != "" {
		s.Directory = filepath.Join(bootstrap.VersionedDir(bootstrap.ResolvePath(o.directory, ".", home)), "runs")
	}
	if o.inventory != "" {
		s.Inventory = bootstrap.ResolvePath(o.inventory, ".", home)
	}
	if o.server != "" {
		s.TFTP.Server = o.server
	}
	if o.root != "" {
		s.TFTP.Root = o.root
	}
}

func (r Runtime) loadCredentials(ctx context.Context, path, explicit string) (map[string]string, error) {
	envFile := bootstrap.ResolvePath(explicit, ".", r.Home)
	if envFile == "" && path != "" {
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
