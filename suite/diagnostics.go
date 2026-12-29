package suite

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/admission"
	"github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

// The assistant can see aggregate capacity only. The operator owns the
// per-job handles, cancellation, device addresses and publication names.
type jobSummary struct {
	Module   string `json:"module"`
	Running  int    `json:"running"`
	Waiting  int    `json:"waiting"`
	Active   int    `json:"active"`
	Commands int    `json:"commands"`
	InFlight int    `json:"in_flight"`
}

func diagnosticOperation(action string) operator.Operation {
	modules := []string{"baseline", "fabric", "firemon", "netops", "swtele", "wireless"}
	description := "按模块查看当前采集任务数量、排队、会话及命令计数，仅返回汇总"
	output := operator.ResultSchemaFor[jobSummary]()
	if action == "settings.explain" {
		description = "按模块解释采集并发、超时、证据新鲜度与各层来源，含当前会话上限"
		output = operator.ResultSchema()
		props := input{}
		for _, k := range []string{"module", "source", "device_timeout", "login_timeout", "command_timeout", "runtime", "running_config", "fast", "refresh_mode", "retry_after"} {
			props[k] = input{"type": "string"}
		}
		for _, k := range []string{"requested", "effective", "module_parallel", "max_parallel", "config_versions", "full_days", "daily_days"} {
			props[k] = input{"type": "integer", "minimum": 1}
		}
		props["sources"] = input{"type": "object", "additionalProperties": input{"type": "string"}}
		props["limits"] = input{"type": "array", "items": input{"type": "string"}}
		item := input{"type": "object", "properties": props, "additionalProperties": false, "required": []string{"module", "source", "requested", "effective", "module_parallel", "max_parallel", "device_timeout", "login_timeout", "command_timeout", "runtime", "running_config", "sources", "limits"}}
		fields, _ := output["properties"].(input)
		fields["result"] = input{
			"type": "object", "required": []string{"environment", "modules"}, "additionalProperties": false,
			"properties": input{"environment": environmentInput(), "modules": input{"type": "array", "items": item, "minItems": 1, "maxItems": 1}},
		}
	}
	route := append([]string{"netops"}, strings.Split(action, ".")...)
	return operator.Operation{ID: "netops." + action, Route: route, Usage: strings.Join(route, " ") + " --module MODULE", Effect: "read", Description: description,
		InputSchema:  input{"type": "object", "properties": input{"environment": environmentInput(), "module": input{"type": "string", "enum": modules}}, "required": []string{"module"}, "additionalProperties": false},
		OutputSchema: taskSchema(output),
		Invoke: func(ctx context.Context, in input) (input, error) {
			if operator.DeviceAuthorization(ctx) != nil {
				return nil, operator.ErrDenied
			}
			module := property(in, "module")
			if !slices.Contains(modules, module) {
				return nil, operator.ErrArguments
			}
			_, _, _, profile, err := databaseProfile(ctx, property(in, "environment"))
			if err != nil {
				return nil, err
			}
			if profile == nil || profile.Paths.Dir == "" {
				return nil, bootstrap.FieldError("environment")
			}
			doc := newOutcome(action).document()
			if action == "settings.explain" {
				policy, err := profile.ExplainCollection(ctx, module, 0, false)
				if err != nil {
					return nil, err
				}
				policy.Limit(operator.LimitParallel(ctx, policy.Parallel, policy.ModuleParallel), "host")
				doc["result"] = input{"environment": profile.Name, "modules": []bootstrap.ResolvedCollection{policy}}
			} else {
				summary, err := summarizeJobs(ctx, profile, module)
				if err != nil {
					return nil, err
				}
				doc["result"] = summary
			}
			return doc, nil
		}}
}

func summarizeJobs(ctx context.Context, profile *bootstrap.Environment, module string) (jobSummary, error) {
	dir := profile.Paths.AdmissionDir()
	if err := bootstrap.CheckManagedPath(profile.Paths.Dir, dir); err != nil {
		return jobSummary{}, err
	}
	jobs, err := admission.List(ctx, dir)
	if err != nil {
		return jobSummary{}, err
	}
	summary := jobSummary{Module: module}
	for _, job := range jobs {
		if job.Module != module || job.State != "running" {
			continue
		}
		summary.Running++
		summary.Waiting += job.Waiting
		summary.Active += job.Active
		summary.Commands += job.Commands
		summary.InFlight += job.InFlight
	}
	return summary, nil
}

func jobsStatusCommand() *cobra.Command {
	op := diagnosticOperation("jobs.status")
	var module string
	c := &cobra.Command{Use: "status", Short: op.Description, Args: cobra.NoArgs, PreRunE: validateSuiteSettings, RunE: func(cmd *cobra.Command, _ []string) error {
		env, _ := cmd.Flags().GetString("environment")
		doc, err := op.Invoke(cmd.Context(), input{"module": module, "environment": env})
		if errors.Is(err, operator.ErrArguments) {
			return fmt.Errorf("%w: --module", ncli.ErrUsage)
		}
		if err != nil {
			return err
		}
		if machine(cmd) {
			return writeOperation(cmd, doc)
		}
		s, ok := doc["result"].(jobSummary)
		if !ok {
			return errors.New("netops.jobs.status: invalid job summary")
		}
		return term.Printf(cmd.OutOrStdout(), "%s  任务 %d  排队 %d  会话 %d  已发命令 %d  执行中 %d\n", s.Module, s.Running, s.Waiting, s.Active, s.Commands, s.InFlight)
	}}
	c.Flags().StringVar(&module, "module", "", "采集模块")
	ncli.SetResultSchema(c, "netops.jobs.status.v1")
	return c
}
