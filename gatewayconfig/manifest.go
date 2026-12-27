// Package gatewayconfig validates MCP manifest references for both the
// settings CLI and the gateway. No provider credentials are opened.
package gatewayconfig

import (
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/gatework/netops/v2/bootstrap"
)

// Manifest holds public configuration and paths to separate private documents.
type Manifest struct {
	Version  int               `yaml:"version"`
	Netdisco string            `yaml:"netdisco"`
	Zabbix   string            `yaml:"zabbix"`
	Bindings string            `yaml:"bindings"`
	Policy   string            `yaml:"policy"`
	Profiles map[string]string `yaml:"profiles"`
}

// ValidEndpoint permits HTTPS or a loopback HTTP endpoint with no embedded credentials.
func ValidEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return false
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	return u.Scheme == "https" || u.Scheme == "http" && ip.IsLoopback()
}

// Parse resolves all references from the declaring file and checks that they
// stay within the selected environment's configuration and secrets directories.
func Parse(env bootstrap.Env, doc bootstrap.SettingsFile) (Manifest, error) {
	var c Manifest
	if !filepath.IsAbs(doc.Path) || env.CheckConfigPath(doc.Path) != nil ||
		bootstrap.DecodeYAML(doc.Body, &c) != nil || c.Version != 1 {
		return Manifest{}, bootstrap.ErrConfig
	}
	if c.Netdisco == "" && c.Zabbix == "" && len(c.Profiles) == 0 && (!env.Managed() || c.Policy == "") {
		return Manifest{}, bootstrap.ErrConfig
	}
	for _, p := range []*string{&c.Netdisco, &c.Zabbix, &c.Bindings, &c.Policy} {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(filepath.Dir(doc.Path), *p)
		}
	}
	if err := c.CheckPaths(env); err != nil {
		return Manifest{}, err
	}
	for name, endpoint := range c.Profiles {
		if strings.TrimSpace(name) == "" || !ValidEndpoint(endpoint) {
			return Manifest{}, bootstrap.ErrConfig
		}
		c.Profiles[name] = strings.TrimRight(endpoint, "/")
	}
	return c, nil
}

// CheckPaths validates references without opening credentials. Manifests,
// policy and bindings are configuration. The provider documents contain
// bearer tokens and must stay out of a configuration-only backup.
func (c Manifest) CheckPaths(env bootstrap.Env) error {
	if !env.Managed() {
		return nil
	}
	if env.CheckConfigPath(c.Bindings) != nil || env.CheckConfigPath(c.Policy) != nil {
		return bootstrap.ErrConfig
	}
	for _, p := range []string{c.Netdisco, c.Zabbix} {
		if p == "" {
			continue
		}
		rel, err := filepath.Rel(env.Paths("").Secrets(), p)
		if err != nil || rel == "." || !filepath.IsLocal(rel) || env.CheckPath(p) != nil {
			return bootstrap.ErrConfig
		}
	}
	return nil
}

// LayoutSpec registers offline MCP validation and the gateway's managed stores.
func LayoutSpec() bootstrap.ModuleSpec {
	return bootstrap.ModuleSpec{
		Name:     "net-mcp",
		Purposes: []bootstrap.Purpose{bootstrap.Observations, bootstrap.Security},
		Validate: func(env bootstrap.Env, doc bootstrap.SettingsFile) error {
			_, err := Parse(env, doc)
			return err
		},
	}
}
