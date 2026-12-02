package netops

import (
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
	"github.com/gatework/netops/inventory"
	"github.com/gatework/netops/store/disk"
)

type settings struct {
	Inventory string                   `yaml:"inventory,omitempty" json:"inventory,omitempty"`
	Netdisco  inventory.NetdiscoConfig `yaml:"netdisco" json:"netdisco"`
	Directory string                   `yaml:"directory" json:"directory"`
	Parallel  int                      `yaml:"parallel" json:"parallel"`
	Timeout   time.Duration            `yaml:"timeout" json:"timeout"`
	SSH       sshSettings              `yaml:"ssh" json:"ssh"`
	TFTP      transferSettings         `yaml:"tftp" json:"tftp"`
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
	s := defaults(e)
	document, err := e.ReadSettings(ctx, o.config, o.noSettings)
	if err != nil {
		return s, "", bootstrap.ErrConfig
	}
	path := document.Path
	if err := bootstrap.DecodeYAML(document.Body, &s); err != nil {
		return s, path, bootstrap.ErrConfig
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
	base := "."
	if path != "" {
		base = filepath.Dir(path)
	}
	for _, p := range []*string{&s.Directory, &s.Inventory, &s.SSH.KnownHosts, &s.Netdisco.CacheDirectory} {
		*p = bootstrap.ResolvePath(*p, base, r.Home)
	}
	if o.directory != "" {
		s.Directory = filepath.Join(bootstrap.ResolvePath(o.directory, ".", r.Home), "runs")
	}
	if o.inventory != "" {
		s.Inventory = bootstrap.ResolvePath(o.inventory, ".", r.Home)
	}
	if o.server != "" {
		s.TFTP.Server = o.server
	}
	if o.root != "" {
		s.TFTP.Root = o.root
	}
	return s, path, s.validate()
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
