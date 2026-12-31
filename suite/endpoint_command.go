package suite

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
)

const endpointID = "netops.diagnose.endpoint"

func endpointSchema() input {
	props := input{"environment": environmentInput()}
	for _, key := range []string{"target", "gateway", "vrf", "region", "from", "until"} {
		props[key] = input{"type": "string", "minLength": 1, "maxLength": 128}
	}
	props["recheck"] = input{"type": "string", "minLength": 1, "maxLength": maxEndpointRef}
	props["vlan"] = input{"type": "integer", "minimum": 1, "maximum": int(fabric.MaxVLAN)}
	props["vni"] = input{"type": "integer", "minimum": 1, "maximum": int(fabric.MaxVNI)}
	for _, key := range []string{"select", "exclude", "collection"} {
		props[key] = input{"type": "array", "minItems": 1, "items": input{"type": "string", "minLength": 1}, "maxItems": 256}
	}
	return input{"type": "object", "properties": props, "required": []string{"target"}, "additionalProperties": false}
}

func endpointOperation() operator.Operation {
	op := operator.Operation{
		ID: endpointID, Route: []string{"netops", "diagnose", "endpoint"}, Usage: "netops diagnose endpoint TARGET", Effect: "read",
		Description:  "离线排查终端到第一跳网关的访问故障，分列事发时段和当前接入、认证、上联及网关候选。from 与 until 成对使用 RFC3339，固定 collection 仅回放，交接时以 recheck 单独复验原时窗、原批次及当时判断",
		InputSchema:  endpointSchema(),
		OutputSchema: taskSchema(operator.ResultSchemaFor[endpointReport]()),
		Invoke:       invokeEndpoint,
	}
	root := &cobra.Command{Use: "netops"}
	root.PersistentFlags().String("environment", "", "")
	parent := &cobra.Command{Use: "diagnose"}
	cmd := endpointCommand()
	parent.AddCommand(cmd)
	root.AddCommand(parent)
	bound, err := op.WithCommandRoute(cmd, operator.Route{Path: "diagnose.endpoint", Action: "diagnose.endpoint", Effect: "read", Operands: "target", Flags: "region vrf vni vlan gateway from until collection recheck"})
	if err != nil {
		panic(err)
	}
	return bound
}

type endpointQuery struct {
	pathRequest
	labels               endpointLabels
	recheck              *endpointTicket
	original             input
	environment, gateway string
	from, until          time.Time
}

func parseEndpoint(in input, now time.Time) (endpointQuery, error) {
	if err := validateQueryScope(in); err != nil {
		return endpointQuery{}, err
	}
	if _, ok := in["recheck"]; ok {
		return parseEndpointTicket(in, now)
	}
	var q endpointQuery
	var err error
	q.original = in
	q.environment = property(in, "environment")
	q.Source, err = endpointAddress("target", property(in, "target"))
	if err != nil {
		return q, err
	}
	q.SourceVRF = property(in, "vrf")
	q.SrcScope.Region = property(in, "region")
	q.SrcScope.VLAN, err = pageNumber(in, "vlan", 0, 1, int(fabric.MaxVLAN))
	if err != nil {
		return q, err
	}
	q.SrcScope.VNI, err = pageNumber(in, "vni", 0, 1, int(fabric.MaxVNI))
	if err != nil {
		return q, err
	}
	scope, err := parseDeviceScope(in)
	if err != nil {
		return q, err
	}
	q.Selector = scope.selector
	pins, err := conditions(in["collection"])
	if err != nil {
		return q, err
	}
	q.Pins, err = collectionPins(pins, diagnosisDomains("endpoint"))
	if err != nil {
		return q, err
	}
	if raw, ok := in["gateway"]; ok {
		v, _ := raw.(string)
		gw, e := netip.ParseAddr(v)
		ip, _ := netip.ParseAddr(q.Source)
		if e != nil || gw.Zone() != "" || gw.IsUnspecified() || gw.IsMulticast() || ip.IsValid() && ip.BitLen() != gw.Unmap().BitLen() {
			return q, ncli.WithIssue(fmt.Errorf("%w: 网关须为同地址族的单播 IP", ncli.ErrUsage), "gateway", "invalid_value")
		}
		q.gateway = gw.Unmap().String()
	}
	return q.withIncidentWindow(in, now)
}

func (q endpointQuery) withIncidentWindow(in input, now time.Time) (endpointQuery, error) {
	_, start := in["from"]
	_, end := in["until"]
	if !start && !end {
		return q, nil
	}
	if len(q.Pins) > 0 {
		return q, ncli.WithIssue(fmt.Errorf("%w: 固定批次不能同时指定事发时段", ncli.ErrUsage), "collection", "constraint")
	}
	for _, field := range []string{"from", "until"} {
		when, e := time.Parse(time.RFC3339Nano, property(in, field))
		if e != nil || when.IsZero() || when.After(now) {
			return q, ncli.WithIssue(fmt.Errorf("%w: --from 和 --until 必须成对指定，使用含时区的 RFC3339，不能晚于当前时间", ncli.ErrUsage), field, "invalid_value")
		}
		if field == "from" {
			q.from = when.UTC()
		} else {
			q.until = when.UTC()
		}
	}
	if !q.from.Before(q.until) {
		return q, ncli.WithIssue(fmt.Errorf("%w: 起始时间须早于截止时间", ncli.ErrUsage), "until", "constraint")
	}
	return q, nil
}

func endpointCommand() *cobra.Command {
	c := &cobra.Command{
		Use: "endpoint IP或MAC", Short: "离线排查终端到第一跳网关，分列事发和当前证据", Args: cobra.ExactArgs(1),
		PreRunE: validateSuiteSettings,
		Example: "  netops diagnose endpoint 192.0.2.10 --select site=hq --vrf production\n  netops diagnose endpoint 192.0.2.10 --from 2026-12-20T14:00:00+08:00 --until 2026-12-20T14:30:00+08:00\n  netops diagnose endpoint 192.0.2.10 --gateway 192.0.2.1 --json",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateQueryFlags(cmd); err != nil {
				return err
			}
			env, _ := cmd.Flags().GetString("environment")
			in := input{"target": args[0], "environment": env}
			for field := range strings.FieldsSeq("from until gateway region vrf vlan vni select exclude collection recheck") {
				f := cmd.Flags()
				if !f.Changed(field) {
					continue
				}
				switch field {
				case "vni", "vlan":
					in[field], _ = f.GetInt(field)
				case "select", "exclude", "collection":
					in[field], _ = f.GetStringArray(field)
				default:
					in[field], _ = f.GetString(field)
				}
			}
			doc, err := invokeEndpoint(cmd.Context(), in)
			if err != nil {
				return err
			}
			if machine(cmd) {
				err = writeOperation(cmd, doc)
			} else {
				report, ok := doc["result"].(endpointReport)
				if !ok {
					return fmt.Errorf("diagnose endpoint: missing report")
				}
				err = renderEndpoint(cmd.OutOrStdout(), report)
			}
			if err != nil {
				return err
			}
			return reportedStatus(doc)
		}}
	f := c.Flags()
	f.String("recheck", "", "使用原诊断 next_actions 中的引用复验，不能叠加筛选、时段或批次")
	f.String("from", "", "事发时段起点，含时区 RFC3339")
	f.String("until", "", "事发截止时间，不含该时刻，与 --from 成对使用")
	f.String("gateway", "", "核对预期网关 IP，保留冲突候选")
	f.String("vrf", "", "用户网络的路由实例")
	f.String("region", "", "限定 Fabric 区域")
	f.Int("vlan", 0, "用户 VLAN")
	f.Int("vni", 0, "用户 VNI")
	f.StringArray("select", nil, "纳入设备，如 site=hq，可重复")
	f.StringArray("exclude", nil, "排除设备，可重复")
	f.StringArray("collection", nil, "仅回放列出的 模块=采集ID，可重复，与事发时段互斥")
	ncli.SetResultSchema(c, endpointID+".v1")
	return c
}

func invokeEndpoint(ctx context.Context, in input) (input, error) {
	t := newOutcome("diagnose.endpoint")
	q, err := parseEndpoint(in, t.generated)
	if err != nil {
		return nil, err
	}
	if !isAssistant(ctx) {
		q.labels = make(endpointLabels)
	}
	result, err := q.diagnose(ctx, t)
	if err != nil {
		return nil, err
	}
	if len(q.labels) > 0 {
		q.labels.restore(&result)
	}
	doc := t.document()
	doc["result"] = result
	return doc, nil
}
