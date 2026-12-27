package netops

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/gatework/netops/v2/bootstrap"
)

type migrationPreview struct {
	DryRun   bool             `json:"dry_run"`
	Files    []migrationEntry `json:"files"`
	Excluded []string         `json:"excluded"`
}

type migrationEntry struct {
	Source      string   `json:"source"`
	Destination string   `json:"destination"`
	Review      []string `json:"review"`
}

// Only inspect recognized configuration documents, never files referenced by
// those documents. Report schema keys and review actions, not scalar values.
func previewMigration(ctx context.Context, e bootstrap.Env, source string) (migrationPreview, error) {
	out := migrationPreview{true, []migrationEntry{}, []string{"credentials", "databases", "cache", "history", "recordings", "authorizations"}}
	source = bootstrap.ResolvePath(source, ".", e.Home)
	st, err := os.Lstat(source)
	if err != nil || !st.IsDir() {
		return out, bootstrap.FieldError("from-config")
	}
	l, err := bootstrap.ResolveLayout(e)
	if err != nil {
		return out, err
	}
	check := migrationCheck{source, l, appendMigration(&out)}
	for _, spec := range modules() {
		app := spec.Name
		if err := check.inspect(ctx, app+".yml", app, e.EnvironmentName(nil)); err != nil {
			return out, err
		}
	}
	dir := filepath.Join(source, "environments")
	if err = bootstrap.CheckManagedPath(source, dir); err != nil {
		return out, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return out, err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			if _, err = l.Environment(entry.Name()); err != nil {
				return out, err
			}
			for _, spec := range modules() {
				app := spec.Name
				if err := check.inspect(ctx, filepath.Join("environments", entry.Name(), app+".yml"), app, entry.Name()); err != nil {
					return out, err
				}
			}
		} else if name, ok := strings.CutSuffix(entry.Name(), ".yml"); ok {
			if _, err = l.Environment(name); err != nil {
				return out, err
			}
			if err = check.inspect(ctx, filepath.Join("environments", entry.Name()), "", name); err != nil {
				return out, err
			}
		}
	}
	slices.SortFunc(out.Files, func(a, b migrationEntry) int { return strings.Compare(a.Source, b.Source) })
	return out, nil
}

type migrationCheck struct {
	source string
	layout bootstrap.Layout
	add    func(string, string, []string)
}

func (c migrationCheck) inspect(ctx context.Context, rel, module, name string) error {
	source, l := c.source, c.layout
	file := filepath.Join(source, rel)
	if err := bootstrap.CheckManagedPath(source, filepath.Dir(file)); err != nil {
		return err
	}
	if info, err := os.Lstat(file); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return c.record(rel, module, name, []string{"symlink_not_followed", "manual_import_required"})
	}
	if err := bootstrap.CheckManagedPath(source, file); err != nil {
		return err
	}
	body, ok, err := bootstrap.ReadFile(ctx, file, true)
	if err != nil || !ok {
		return err
	}
	var fields map[string]yaml.Node
	if bootstrap.DecodeYAML(body, &fields) != nil {
		return bootstrap.ErrConfig
	}
	// Old profiles and inventories often lived side by side.
	if _, inventory := fields["devices"]; module == "" && inventory {
		return nil
	}
	review := []string{}
	if n, ok := fields["environment"]; ok && module != "" {
		if _, err = l.Environment(n.Value); err != nil {
			return err
		}
		name = n.Value
		review = append(review, "remove:environment")
	}
	if module == "netops" {
		if n, ok := fields["environments"]; ok {
			if n.Kind != yaml.MappingNode {
				return bootstrap.ErrConfig
			}
			for i := 0; i < len(n.Content); i += 2 {
				p, err := l.Environment(n.Content[i].Value)
				if err != nil {
					return err
				}
				c.add(rel+"#environments."+n.Content[i].Value, filepath.Join(p.Config(), "environment.yml"), []string{"split_profile", "check_relative_references", "provision_credentials"})
			}
			review = append(review, "remove:environments")
		}
	}
	return c.record(rel, module, name, append(review, reviewFields(fields)...))
}

func (c migrationCheck) record(rel, module, name string, review []string) error {
	p, err := c.layout.Environment(name)
	if err != nil {
		return err
	}
	dest := filepath.Join(p.Config(), "environment.yml")
	if module != "" {
		m, err := p.Module(module)
		if err != nil {
			return err
		}
		dest = m.ConfigFile()
	}
	c.add(rel, dest, review)
	return nil
}
func reviewFields(fields map[string]yaml.Node) []string {
	var review []string
	for _, field := range []string{"directory", "data_dir", "backup_dir", "journal", "snapshot_dir", "plans_dir", "events_file", "cache_dir", "hits_dir"} {
		if _, ok := fields[field]; ok {
			review = append(review, "remove:"+field)
		}
	}
	for _, pair := range [][2]string{{"cache", "dir"}, {"netdisco", "cache_directory"}, {"events", "file"}} {
		n := fields[pair[0]]
		if n.Kind == yaml.MappingNode {
			for i := 0; i < len(n.Content); i += 2 {
				if n.Content[i].Value == pair[1] {
					review = append(review, "remove:"+pair[0]+"."+pair[1])
				}
			}
		}
	}
	for _, field := range []string{"ssh", "inventory", "env_file", "netdisco", "cache", "events", "paths", "profiles", "policy", "bindings"} {
		if _, ok := fields[field]; ok {
			review = append(review, "review:"+field)
		}
	}

	return review
}

func appendMigration(out *migrationPreview) func(string, string, []string) {
	seen := map[string]int{}
	return func(src, dest string, review []string) {
		key := strings.ToLower(dest)
		if prev, ok := seen[key]; ok {
			out.Files[prev].Review = append(out.Files[prev].Review, "destination_conflict")
			review = append(review, "destination_conflict")
		}
		seen[key] = len(out.Files)
		if _, err := os.Lstat(dest); !errors.Is(err, fs.ErrNotExist) {
			review = append(review, "destination_exists")
		}
		out.Files = append(out.Files, migrationEntry{src, dest, review})
	}

}
