package netops

import (
	"context"
	"fmt"
	"maps"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/term"
)

type validationResult struct {
	Valid               bool     `json:"valid"`
	Path                string   `json:"path"`
	Scope               string   `json:"scope"`
	Environment         string   `json:"environment,omitempty"`
	EnvironmentPath     string   `json:"environment_path,omitempty"`
	IgnoredDeclarations bool     `json:"ignored_declarations,omitempty"`
	Checked             []string `json:"checked,omitempty"`
}

type settingsValidator struct {
	runtime Runtime
	base    *options
}

func (v settingsValidator) run(c *cobra.Command, args []string) error {
	ctx := c.Context()
	r, o := v.runtime, *v.base
	all, _ := c.Flags().GetBool("all-environments")
	if r.operatorEnvironment != nil && (all || len(args) > 0) {
		return fmt.Errorf("%w: 当前入口仅允许检查绑定环境", ncli.ErrUsage)
	}
	if len(args) > 0 {
		if o.config != "" || o.noSettings {
			return fmt.Errorf("%w: 请仅指定一个设置文件", ncli.ErrUsage)
		}
		o.config = args[0]
	}
	var doc bootstrap.SettingsFile
	var err error
	if !all || !r.env().Managed() {
		doc, err = r.env().ReadSettings(ctx, o.config, o.noSettings)
		if err != nil {
			return fmt.Errorf("%w: %w", bootstrap.ErrConfig, err)
		}
	}
	res := validationResult{Path: doc.Path, Scope: "selected"}
	if all {
		if o.environment != "" || o.noSettings {
			return fmt.Errorf("%w: 全量检查不可指定单一环境或跳过设置", ncli.ErrUsage)
		}
		res.Scope = "declared"
		if r.env().Managed() {
			if o.config != "" {
				return ncli.ErrUsage
			}
			res.Scope = "managed"
			res.Path = r.Environ["GATEWORK_HOME"]
			res.Checked, err = r.validateEnvironments(ctx)
		} else {
			res.Checked, err = r.validateDeclarations(ctx, doc)
		}
	} else {
		err = r.validateSelected(ctx, doc, o, &res)
	}
	if err != nil {
		return err
	}
	res.Valid = true
	if machine, _ := c.Flags().GetBool("json"); machine {
		return ncli.WriteCommandResult(c, res, nil)
	}
	if all && r.env().Managed() {
		return term.Printf(c.OutOrStdout(), "各环境公共配置及已安装模块配置有效 %s\n", strings.Join(res.Checked, "、"))
	}
	if all {
		return term.Printf(c.OutOrStdout(), "设置有效 %s，已校验文件内全部环境 %s\n", term.SingleLine(doc.Path), strings.Join(res.Checked, "、"))
	}
	if res.IgnoredDeclarations {
		if err := term.Printf(c.OutOrStdout(), "当前使用共享环境，未采用候选文件中的环境声明。请用 --all-environments 单独检查。\n"); err != nil {
			return err
		}
	}
	return term.Printf(c.OutOrStdout(), "设置有效 %s，仅检查当前环境 %s %s\n", term.SingleLine(doc.Path), res.Environment, term.SingleLine(res.EnvironmentPath))
}

func (r Runtime) validateSelected(ctx context.Context, doc bootstrap.SettingsFile, o options, res *validationResult) error {
	s, _, err := r.loadDocument(ctx, o, doc)
	if err != nil {
		return err
	}
	if !r.env().Managed() || s.Inventory != "" || s.Netdisco.URL != "" {
		if err = r.validateSource(ctx, s); err != nil {
			return err
		}
	}
	res.Environment = r.env().EnvironmentName(s.profile)
	if s.profile != nil {
		res.EnvironmentPath = s.profile.Path
	}
	res.IgnoredDeclarations = r.operatorEnvironment == nil && len(s.Environments) > 0 && doc.Path != res.EnvironmentPath
	return nil
}

// Candidate validation never substitutes an active profile or reads device
// credentials. Runtime overrides must not mask a broken candidate document.
func (r Runtime) validateDeclarations(ctx context.Context, doc bootstrap.SettingsFile) ([]string, error) {
	var configured settings
	if doc.Path == "" || bootstrap.DecodeYAML(doc.Body, &configured) != nil {
		return nil, bootstrap.ErrConfig
	}
	profiles, err := r.env().DeclaredEnvironments(ctx, doc)
	if err != nil {
		return nil, err
	}
	r.Environ = maps.Clone(r.Environ)
	for k := range r.Environ {
		if strings.HasPrefix(k, "NETOPS_") || strings.HasPrefix(k, "ND_") || k == "GATEWORK_ENVIRONMENT" {
			delete(r.Environ, k)
		}
	}
	r.Source = nil
	if len(profiles) == 0 {
		s, _, err := r.resolveDocument(options{}, doc, configured, nil)
		if err != nil {
			return nil, err
		}
		return []string{"default"}, r.validateSource(ctx, s)
	}
	names := make([]string, 0, len(profiles))
	for i := range profiles {
		p := &profiles[i]
		s, _, err := r.resolveDocument(options{}, doc, configured, p)
		if err == nil {
			err = r.validateSource(ctx, s)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: environment %s", bootstrap.ErrConfig, p.Name)
		}
		names = append(names, p.Name)
	}
	return names, nil
}

func (v settingsValidator) show(c *cobra.Command, _ []string) error {
	r, base := v.runtime, v.base
	ctx := c.Context()
	doc, err := r.env().ReadSettings(ctx, base.config, base.noSettings)
	if err != nil {
		return bootstrap.ErrConfig
	}
	s, _, err := r.loadDocument(ctx, *base, doc)
	if err != nil {
		return err
	}
	return r.printSettings(c, s, doc)
}
