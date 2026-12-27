package netops

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	bam "github.com/gatework/bam-cli/operator"
	baseline "github.com/gatework/baseline/operator"
	fabric "github.com/gatework/fabric/operator"
	firemon "github.com/gatework/firemon/operator"
	"github.com/gatework/netops-cli/gatewayconfig"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/term"
	swtele "github.com/gatework/swtele/operator"
	wireless "github.com/gatework/wireless/operator"
)

// The CLI is the composition root. A producer owns its purposes and validator.
func modules() []bootstrap.ModuleSpec {
	return []bootstrap.ModuleSpec{
		{Name: "netops", Purposes: []bootstrap.Purpose{bootstrap.Cache, bootstrap.Changes, bootstrap.Collections, bootstrap.Recordings}},
		wireless.LayoutSpec(), fabric.LayoutSpec(), baseline.LayoutSpec(), swtele.LayoutSpec(),
		firemon.LayoutSpec(), bam.LayoutSpec(), gatewayconfig.LayoutSpec(),
	}
}

func checkDocuments(ctx context.Context, e bootstrap.Env, l bootstrap.Layout, name string) error {
	for _, spec := range modules() {
		e.App = spec.Name
		if err := l.CheckModule(name, spec.Name); err != nil {
			return err
		}
		file := e.ConfigPath()
		body, exists, err := bootstrap.ReadFile(ctx, file, true)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		doc := bootstrap.SettingsFile{Path: file, Body: body}
		if err = bootstrap.CheckModuleSettings(body); err == nil {
			if spec.Validate != nil {
				err = spec.Validate(e, doc)
			} else {
				r := Runtime{Home: e.Home, Environ: e.Environ}
				_, _, err = r.loadDocument(ctx, options{}, doc)
			}
		}
		if err != nil {
			return term.WithIssue(fmt.Errorf("%w: %s", bootstrap.ErrConfig, spec.Name), term.Issue{Code: "invalid_config", Field: spec.Name, Reason: "invalid_module_settings"})
		}
	}
	return nil
}

// A transfer must include public inventory, host keys and nested policies.
// Enumerate existing files without dereferencing links or reading file data.
// Private state lives under secrets and uses a separate delivery channel.
func transferPaths(ctx context.Context, e bootstrap.Env, report *locationsReport, module, purpose string) error {
	if !report.Initialized {
		return bootstrap.FieldError("GATEWORK_HOME")
	}
	l, err := bootstrap.ResolveLayout(e)
	if err != nil {
		return err
	}
	if err = l.CheckEnvironment(report.Environment); err != nil {
		return err
	}
	for _, spec := range modules() {
		if err = l.CheckModule(report.Environment, spec.Name); err != nil {
			return err
		}
	}
	report.Paths = slices.DeleteFunc(report.Paths, func(row bootstrap.Location) bool { return !row.Purpose.Portable() })
	if purpose != "" && purpose != string(bootstrap.Config) {
		return nil
	}
	dir := e.Paths(report.Environment).Config()
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return nil
	}
	return appendConfigFiles(ctx, dir, module, report)
}

func appendConfigFiles(ctx context.Context, dir, module string, report *locationsReport) error {
	seen := map[string]bool{}
	for _, row := range report.Paths {
		seen[row.Path] = true
	}
	specs := modules()
	return filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return bootstrap.FieldError("config")
		}
		if seen[path] {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		part, _, _ := strings.Cut(rel, string(filepath.Separator))
		owner := "shared"
		for _, spec := range specs {
			if part == spec.Name || part == spec.Name+".yml" {
				owner = spec.Name
				break
			}
		}
		if module != "" && module != owner {
			return nil
		}
		filename := strings.ToLower(entry.Name())
		if strings.HasPrefix(filename, ".env") || strings.HasSuffix(filename, ".env") || strings.HasSuffix(filename, ".key") || slices.Contains([]string{"id_ed25519", "id_rsa", "id_ecdsa", "id_dsa"}, filename) {
			return bootstrap.FieldError("secrets")
		}
		report.Paths = append(report.Paths, bootstrap.Location{Purpose: bootstrap.Config, Module: owner, Path: path})
		return nil
	})
}
