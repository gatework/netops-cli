# 从终端排查到第一跳网关

用于一台终端无法访问、间歇掉线或认证后仍不能上网的场景。先核对终端所在网络、故障时间和证据覆盖，再读各层异常。默认只读环境库，不会连接设备、刷新外部系统或核销风险。

## 值班操作

```bash
netops diagnose endpoint 192.0.2.71
netops diagnose endpoint 02:00:00:00:00:71 --select site=campus --vlan 171
netops diagnose endpoint 192.0.2.71 --vrf blue --region west --vni 50171
netops diagnose endpoint 192.0.2.71 --gateway 192.0.2.254
netops diagnose endpoint 192.0.2.71 \
  --from 2026-01-15T12:00:00Z --until 2026-01-15T12:05:00Z --json
netops diagnose endpoint 192.0.2.71 --collection swtele=incident-a --json
```

不提供批次可查询当前视图。明确指定 `--collection` 时，每一项都须提供有效的模块名和采集 ID。脚本若拼出 `--collection=`、空设备选择器或空区域，将返回参数错误。未找到固定批次时保留回放缺口。

只需位置时用 `netops locate`。已有明确对端时用 `netops path` 或 `netops diagnose IP --to IP`。原 `diagnose` 的显式补采流程保留。新子命令只读，不接受 `--collect`、`--all` 或 `--to`。新环境由操作员执行 `netops settings init` 初始化。

## 有 Fabric 学习记录，仍然缺少接入证据

例如值班人员发现同一 IP 在多个交换机上被学习，先用固定批次确认租户范围，再核对接入设备。

```bash
netops diagnose endpoint 192.0.2.71 --collection fabric=incident-a --json
netops fabric locate 192.0.2.71 --collection incident-a --detail --json
```

`fabric_learning` 按区域、VRF、VLAN、VNI 列出最多八组记录及观测时段。本地、远端、对端学习统计的是表项数。一台终端可以有多条记录。当前查询按快速时效判断，默认 30 分钟。固定批次只说明历史状态。缺失和冲突时先核对范围，再查接入端口与实际业务结果。`no_endpoint_evidence` 指缺少接入证据，学习记录不能单独证明终端已接入或业务恢复。旧复验单仍可读取，跨判定版本会提示 `rules_changed`。

## 判断边界

- 没有时间参数时，按每个来源最新的范围匹配批次查当前。缺少成员、采集失败和过期会留下缺口。端点定位、其他运行态、配置的默认复用窗口分别是 30 分钟、120 分钟、48 小时，以环境实际配置为准。
- `--from` 与 `--until` 成对提供含时区的 RFC3339 时间。区间左闭右开，当前结果独立查询。按各来源原始命令时间选整批，保留失败尝试。跨来源批次必须互为唯一最近的实采时钟才分入同一组，同一来源每组至多一批。等距候选分开呈现，标记 `ambiguous_window_match`。跨域运行证据的完整跨度超过五分钟时不能拼成一条链。组内观察不代表整个区间持续正常或异常。
- 每个模块至多选择 12 个批次，超过 8192 个候选成员的模块停止窗口推断。最多展示 12 组，每组 48 条观测与 24 条网关候选。遇到 `window_truncated` 或其他截断提示，请缩小时间或网络范围。相邻配置批次不替代事发时段内缺失的配置。
- `--collection` 仅回放指定来源，每个模块一次，和事发时间互斥。回放保留原采样时钟，不以今天的时间判断历史是否过期。回放整批可能含有窗口外命令，阅读时重新核对时间。回放不会给历史加保留锁，已过轮替期的批次可能无法找回。
- `--select`、`--exclude` 限定设备，`--region` 和 `--vni` 限定 Fabric 分支。物理站点与 Fabric 区域不能互相推导。IP 与 MAC 关联冲突时分别保留事实，禁止把当前接入情况倒推到事发时刻。
- 需要 AP 硬件、用户 VLAN、终端关联和转发位置共同支持，才可沿 AP 推断用户本地转发。仅有 AP 物理邻接时不能将交换机策略或上联归因给用户。
- `--gateway` 用于比对预期 IP。三层接口、VRRP/HSRP 虚拟地址特征及 Anycast SVI 都是候选。默认路由实例可传 `--vrf default`。显式指定区域和 VLAN 或 VNI 后，若唯一网络的既定配置检查确认 SVI 缺失或地址漂移，则保留配置异常。候选重复、与预期不符或实际用户默认路由缺证时，应核对终端默认路由。配置命中、SVI Up 均不能证明用户访问成功。

## 脚本与交接

`--json` 使用 `gatework.operation.v2`，操作 ID 为 `netops.diagnose.endpoint`。结果有三种读取方式。

| 字段 | 含义 |
|---|---|
| `result.current` | 当前视图 |
| `result.incident[]` | 事发观测组，和当前视图分别呈现 |
| `result.replay` | 固定批次回放，独立于前两种视图 |
| `observations[].step` | 来源、设备、批次、分段依据、接口与原因码 |
| `observed_from`、`observed_until`、`usable` | 每条观测的起止和关联资格 |
| `gateway_candidates[]` | 每个候选的范围、地址、判据和独立时钟 |
| `configuration`、`runtime`、`service` | 各层结果。`observed` 只表示有观测，业务保持 `not_verified` |
| `gaps`、`next_step`、`next_actions` | 组内缺口、下一步以及外层可继续调用的动作 |

本入口发现明确异常时返回 `findings`（3），同时检查缺口。仅有证据缺口时为 `partial`（1），仅剩业务或默认路由待核时为 `needs_review`（4），输入错误为 `invalid`（2）。脚本先解析状态和问题码，保留原始批次 ID。

确认设备和接口后，`external_port` 可作为独立联查的输入。`net-mcp diagnose port` 会查询上游，需另有授权。上游历史查询按 Unix 秒取闭区间，请先核对 `GATEWORK_ENVIRONMENT`、`NET_MCP_CONFIG`、设备绑定和采样时间。联查结果不自动并入本地证据。业务恢复还需同目标、整改后且可追溯的端到端结果。

## 下一班怎样复验

首屏先看异常组和变化，再看各层的证据覆盖。事发组按原时间线编号。终端展示优先级不改变 JSON 组序。`observations[].severity` 保留无线源给出的等级。`comparison` 仅比较有稳定身份和先后关系的接入证据。IP 转配、身份冲突或缺测时，请分别核实，不能从端口或 AP 变化推断业务恢复。

从原报告选择一组 `result.handoffs[]`。`mode=incident` 的 `group` 指向 `result.incident[group]`，`mode=current` 指向原查询时的当前组。`group` 和 `action` 均从 0 开始。取 `next_actions[action]` 中完整的 `cli` 参数数组直接执行。MCP 可用同一动作的工具参数，HTTP 取 `http.arguments`，也可直接使用当前目录返回的后续动作。保留原环境与目标。

```bash
netops diagnose endpoint 192.0.2.71 --environment lab --recheck "$REFERENCE" --json
```

`REFERENCE` 是选中动作的 `arguments.recheck`。它固定查询时点、原筛选条件、事发半开区间、该组原批次、原始选择缺口和规则版本。事发组还固定了原查询用于对照的当前批次。原观察中没有的来源不会因新批次到达而补入。引用只用于读取和比较，含可解码的查询条件及证据标识，按原报告权限保管。校验和仅用于识别复制错误。接班人仍须具备全部来源和身份字段权限。复验不锁定历史，也不会额外保留证据。

| `result.verification.status` | 处理 |
|---|---|
| `matched` | 重算摘要一致，核对 `result.replay` 的原始缺口、判断和下一步。该结论仅对应 `as_of` |
| `unavailable` | 本组或当时的对照批次已不可读。核实轮替记录或原归档 |
| `rules_changed` | 判定版本或复用窗口不同，保留原报告并核对规则差异 |
| `changed` | 证据投影或判断摘要有变化，按设备、采集 ID 和观测时间人工复核 |

后三项均按 `partial` 处理。引用无效、超长、与目标或环境不匹配或叠加新条件时拒绝请求。无原始批次的空组不生成复验动作。要看今天的状态，请单独运行一次新诊断。只想回放明确列出的整批时使用原 `--collection`，该入口不应用事发窗口。
