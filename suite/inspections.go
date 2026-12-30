package suite

import (
	"context"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
)

type inspectionSpec struct {
	name, description string
	output            func() input
	run               func(context.Context, input) (input, error)
}

var portSpec = inspectionSpec{"port", "离线核对单个端口的配置管理状态与实测管理、链路状态。指定 Baseline 和 SWTele 批次，或用 current 从本地选择并返回批次，不执行采集或销项。", operator.ResultSchemaFor[portCheck], checkPort}

var inspections = []inspectionSpec{
	portSpec,
	{"clock", "离线核对一台设备的 NTP 配置、同步状态和可比对的时间源。缺少明确状态时停止判断，不补采。", operator.ResultSchemaFor[clockCheck], checkClock},
	{"access", "离线核对单个物理接入口的认证配置与授权会话计数。无会话时报告缺证，不推断业务恢复。", operator.ResultSchemaFor[accessCheck], checkAccess},
	{"uplink", "对同一物理口的两批独立 SWTele 观测核对重启、邻居和聚合连续性，计算 CRC 与输入错误增量。只读，不能证明业务恢复。", operator.ResultSchemaFor[uplinkCheck], checkUplink},
}

func (s inspectionSpec) supportsObject() bool {
	_, available := resolveObject("")
	return available && (s.name == "port" || s.name == "access")
}

func (s inspectionSpec) required() string {
	if s.supportsObject() {
		return "device_key"
	}
	switch s.name {
	case "uplink":
		return "device_key port previous_id runtime_id"
	case "clock":
		return "device_key"
	default:
		return "device_key port"
	}
}

func (s inspectionSpec) flags() string {
	if s.name == "uplink" {
		return s.required()
	}
	if s.supportsObject() {
		return s.required() + " port object_key configuration_id runtime_id"
	}
	return s.required() + " configuration_id runtime_id"
}

func (s inspectionSpec) grant() operator.AccessGroup {
	scope := "port_sources"
	if s.name == "uplink" {
		scope = "uplink_sources"
	}
	return operator.AccessGroup{Effect: "read", Permission: "sensitive_read", Scope: scope, Names: s.name + ".check"}
}

func (s inspectionSpec) operation() operator.Operation {
	id := input{"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,159}$"}
	props := input{
		"environment": environmentInput(), "configuration_id": id, "runtime_id": id,
		"current":    input{"type": "boolean", "const": true, "description": "仅从本地索引选择各维度最新独立观测，禁止回退，不采集。"},
		"device_key": input{"type": "string", "pattern": "^[0-9a-f]{64}$"},
		"port":       input{"type": "string", "maxLength": 64, "pattern": "^[A-Za-z][A-Za-z-]*[0-9]+([./:-][0-9]+)*$"},
	}
	schema := input{"type": "object", "properties": props, "additionalProperties": false,
		"required": strings.Fields(s.required()),
		"oneOf": []input{
			{"required": []string{"configuration_id", "runtime_id"}, "not": input{"required": []string{"current"}}},
			{"required": []string{"current"}, "not": input{"anyOf": []input{
				{"required": []string{"configuration_id"}}, {"required": []string{"runtime_id"}},
			}}},
		},
	}
	flags := s.flags()
	usage := "netops " + s.name + "-check --device-key KEY"
	if s.name == "clock" {
		delete(props, "port")
	} else if s.supportsObject() {
		props["object_key"] = input{"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "基线诊断或配置模型中的物理接口对象键。与 port 互斥，仅限固定的 configuration_id 和 runtime_id。"}
		schema["allOf"] = []input{{"oneOf": []input{
			{"required": []string{"port"}},
			{"required": []string{"object_key"}},
		}}, {"not": input{"required": []string{"object_key", "current"}}}}
		usage += " (--port PORT --current | (--port PORT | --object-key KEY) --configuration-id ID --runtime-id ID)"
	} else {
		usage += " --port PORT"
	}
	if s.name == "uplink" {
		delete(props, "current")
		delete(props, "configuration_id")
		delete(schema, "oneOf")
		props["previous_id"] = id
		usage += " --previous-id ID --runtime-id ID"
	} else {
		flags += " current"
		if !s.supportsObject() {
			usage += " (--current | --configuration-id ID --runtime-id ID)"
		}
	}
	validate := operator.InputValidator(schema)
	op := operator.Operation{ID: "netops." + s.name + ".check", Usage: usage, Effect: "read", Description: s.description,
		InputSchema: schema, OutputSchema: taskSchema(s.output()),
		Invoke: func(ctx context.Context, args input) (input, error) {
			if err := validate(args); err != nil {
				return nil, err
			}
			return s.run(ctx, args)
		},
	}
	root := &cobra.Command{Use: "netops"}
	root.PersistentFlags().String("environment", "", "")
	cmd := s.declaration()
	root.AddCommand(cmd)
	bound, err := op.WithCommandRoute(cmd, operator.Route{Path: s.name + "-check", Effect: op.Effect, Action: s.name + ".check", Flags: flags, Required: s.required()})
	if err != nil {
		panic(err) // The compiled command and operation declarations disagree.
	}
	// Personal sessions also need the sensitive read gate before discovery.
	return operator.DeclareAccess([]operator.Operation{bound}, []operator.AccessGroup{s.grant()})[0]
}

func (s inspectionSpec) command() *cobra.Command {
	op := s.operation()
	c := s.declaration()
	// Validate required flags in Args so the shared CLI classifies missing
	// pins as usage errors, before Cobra's untyped post-PreRun check.
	c.Args = cobra.MatchAll(cobra.NoArgs, func(cmd *cobra.Command, _ []string) error {
		return cmd.ValidateRequiredFlags()
	})
	c.PreRunE = validateSuiteSettings
	c.RunE = func(c *cobra.Command, _ []string) error {
		args := input{}
		if env, _ := c.Flags().GetString("environment"); env != "" {
			args["environment"] = env
		}
		for key := range strings.FieldsSeq(s.flags()) {
			if c.Flags().Changed(key) {
				args[key], _ = c.Flags().GetString(key)
			}
		}
		if c.Flags().Changed("current") {
			args["current"], _ = c.Flags().GetBool("current")
		}
		doc, err := op.Invoke(c.Context(), args)
		if err != nil {
			return err
		}
		return showRouted(c, doc)
	}
	return c
}

func (s inspectionSpec) declaration() *cobra.Command {
	c := &cobra.Command{Use: s.name + "-check", Short: s.description, GroupID: "network", Args: cobra.NoArgs}
	c.Flags().SetNormalizeFunc(wireFlagName)
	c.Flags().String("device-key", "", "两批次的同一设备键")
	c.Flags().String("runtime-id", "", "SWTele 批次")
	if s.name != "clock" {
		c.Flags().String("port", "", "单个物理端口")
	}
	if s.name == "uplink" {
		c.Flags().String("previous-id", "", "较早的 SWTele 批次")
	} else {
		c.Flags().String("configuration-id", "", "Baseline 批次")
		c.Flags().Bool("current", false, "从本地选择最新独立观测，不触发采集")
		c.MarkFlagsRequiredTogether("configuration-id", "runtime-id")
		c.MarkFlagsOneRequired("current", "configuration-id")
		c.MarkFlagsMutuallyExclusive("current", "configuration-id")
	}
	if s.supportsObject() {
		c.Flags().String("object-key", "", "基线接口对象键，替代 --port，须指定两份固定批次")
		c.MarkFlagsOneRequired("port", "object-key")
		c.MarkFlagsMutuallyExclusive("port", "object-key")
		c.MarkFlagsMutuallyExclusive("object-key", "current")
	}
	for key := range strings.FieldsSeq(s.required()) {
		_ = c.MarkFlagRequired(key)
	}
	ncli.SetResultSchema(c, "netops."+s.name+".check.v1")
	return c
}
