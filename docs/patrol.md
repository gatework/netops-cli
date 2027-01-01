# 日常巡检与值班交接

先运行 `netops patrol`，阅读置顶的证据缺口。检查对象数为零时，不能据此宣布健康。按规则命中、差异、待核、通过分组。规则命中可能仍需核实业务影响。组内优先处理高严重度、大影响项，同级再看新增或恶化。影响值的单位由各域给出，端口数、设备数不能直接相加为用户数。

```sh
netops patrol --json
netops patrol --change new,worse,resolved
netops patrol --module fabric --fabric west --issues --limit 3
netops fabric patrol --fabric west --before "$BATCH_A" --after "$BATCH_B" --detail
baseline patrol --change persistent --failures-only
swtele patrol --failures-only --detail
wireless patrol --issues
bam patrol --failures-only
firemon patrol --detail
```

六个独立入口也可写成 `netops <模块> patrol`。总览按域查询用 `--module`，指定区域时同时选 fabric。所有巡检均离线读取已有记录，不采集、不核销、不执行整改。新环境用 `netops settings init --environment lab` 显式创建配置。已有文件保留。

## 同一批 AP 告警先查哪一条

```sh
netops patrol --detail
netops patrol --event "$REF" --detail
netops patrol --module wireless --focus ap --issues
netops patrol --module wireless --before "$BEFORE" --after "$AFTER" --event "$REF" --json
```

从明细复制 `e_` 开头的单条事件引用或 `g_` 开头的本批次关联组引用。事件按同一环境、规则和稳定对象追踪。先看有影响证据的 P1，再看 P2。P3 中要区分证据缺失、影响待核与本轮规则通过。事件消失不能确认恢复。`event.basis` 的 `saved` 代表已保存的评估或常规调度依据，`preview` 代表离线预览，均不在查询时新增记录。

关联在授权范围内、筛选和分页之前计算。组内数字是原告警条数，同设备、同对象、同清单站点与同上联的组可能重叠。只查无线时没有交换机联查。需要核对共同上联时使用不限定模块的 `netops patrol`，保留原环境和调度回执。

只有无线和 SWTele 都获准读取、常规轮次通过校验，且 AP 的 MAC、转发表、接入口和唯一上联在五分钟内相互吻合，才关联上联。每次最多重放八个不同 AP 的位置。超出时显示 `uplink_join_budget`，保留全部告警，整批暂不归并上联。可用 `netops locate` 按报障 AP 的 MAC 单独核实。共同上联只提供排查方向。

## 先核对本轮依据

- 只有常规调度进程会登记轮次。普通查询、单设备补采、专项采样和 `schedule run --once` 不会成为自动比较的基准。常规计划默认关闭，快速指标 30 分钟，其他运行态 120 分钟，运行配置 48 小时。领域规则仍可要求更短的有效期。
- 在 `netops schedule status --job fabric.runtime --json` 中分别检查进程结果和 `regular_receipt`。任务目录的每个 `<job>.patrol-v1.json` 最多存 32 条带校验摘要的尝试记录，含选择范围、实际覆盖、发布 ID 与时钟。回执不延长原批次保留期。复用旧观测、执行失败、未发布、缺少可核验时钟，都不能冒充完整的新一轮。
- 自动比较按环境、模块和任务类别分别选取两轮范围一致、实际覆盖相同的成功观测。先查运行态，再查快速指标和配置，基线与防火墙只选配置。保留最近不完整的提示，即使能比较先前两轮也要检查提示。跨范围或源证据已轮替时保守待核。
- 没有可验证的两轮时，查看最近观测和来源。老库可用 `--before` 与 `--after` 一起指定两份同类 ID。Fabric、Baseline、Wireless 用采集批次，SWTele 用台账批次，Firemon 用快照，BAM 用同查询的两份快照。手选时核对时间、范围与采集维度。仅查询不会改写已冻结的结论。
- 在环境配置目录编辑 `bam/patrol.yml` 和 `firemon/patrol.yml` 两个可选模板。默认全注释。前者复核已留存的 DNS 记录与视图，后者用配置核对关键流预期，不代表实时可达性。缺清单时只说明已有证据与限制，BAM 不把临时查询自动配成两轮。

## 无线值班示例

`netops wireless patrol` 和 `netops patrol --module wireless` 展示相同的授权范围。先核对最近一次采集与本次评估各覆盖多少台控制器。只要有缺口，就要查清哪些结论受影响。复核命令保留当前环境，按对象查询时固定证据批次。查看计划使用 `netops schedule plan`，它不会启动采集。

`reports[].coverage.reference` 单独表示同批或较早的完整 AP 清单。原始观测数与归并后的 AP 数分别计数。历史清单的 `checks` 是独立的复核提示，不计入本轮统计。总览的 `needs_verification` 已包含在 `failures` 内。复查历史登记沿用返回的 `next_action`，无需从多台控制器手工拼接批次。

- 想核对数据时效时执行 `netops wireless coverage`，加 `--verbose` 对照实际观测时间。核对配对时执行 `netops wireless redundancy`。它们都能按 `--select` 与 `--exclude` 缩小范围。
- 聚焦 AP 用 `netops patrol --module wireless --focus ap`，核对本批主备关系用 `netops wireless patrol --focus redundancy`。简版默认显示 3 条和一个优先操作，`--detail` 展开证据。没有可比依据时不能确认恢复。
- 脚本可用 `netops evidence wireless.coverage --json` 和 `netops evidence wireless.redundancy --json`。核对主备时先检查完整性与采样时间，单侧可见不代表保护失效。

## 复核与脚本约定

`--issues` 包含差异和未知，`--failures-only` 只列状态为 fail 的规则命中，包含影响待核实项。`--changes` 含新增、恶化、改善、复核通过。精确指定可用 `--change new,worse,improved,resolved,persistent,unchanged,incomparable` 的子集。用 `--rule` 精确匹配详情中的规则 ID。筛选只改变命中项，保留完整授权范围的统计和缺口。默认每页 10 项，详情 50 项，最多 100 项。携带相同参数和 `--cursor` 续读。数据、范围或筛选变化时从首页重查。

`--json` 返回标准操作结果，关注各域的 `source`、`selection`、`comparable` 和 `gaps`。有缺证或未知时状态优先为 `partial`，此时仍须检查规则命中和待核实数。退出码 0 表示正常，1 表示缺证或运行错误，2 表示用法错误，3 表示有规则命中，4 表示有待复核的差异。

MCP 调用 `netops_patrol`，再按授权下钻 `fabric_patrol` 等工具。精确筛选传数组，例如 `{"module":"fabric","region":"west","change":["new","worse"]}`。仅汇总获权范围，设备级权限不使用全域回执。基线需敏感读取权限。交接时写明缺口、优先处理对象、证据 ID 和下一步。不要将缺少记录解读为已恢复。

## 下一班怎样复核

`patrol` 负责挑出异常，`review` 让下一班在授权范围内核验配置、运行态和业务结果。两个入口都只读。先选交接主题，再从结果里摘取同一环境的证据 ID 和对象键。

| 症状 | 第一条命令 | 要核对的已有记录 |
|---|---|---|
| 终端反复掉线 | `netops review --case endpoint` | 同一站点、终端和时段的关联、端口计数、转发与访问判定 |
| 域名切换后不同办公室表现不一致 | `netops review --case dns` | 每个视图的记录和部署回执、客户端回答与实际访问流 |
| 整改后监控仍异常 | `netops review --case monitor` | 同设备的配置、运行样本以及监控接收端结果 |

主题只选择来源并列出交接步骤。先用原有查询确定具体目标。仅靠名称相同、事件同时发生或某条告警消失，不能认定它们相关或已经恢复。多周期独立选取可核验的常规轮次，按对象与证据层选较新观测。同一时刻结论相反时标为待核。调度中的退避或发布等待超时单列，跳过的时隙不充当采集尝试。

例如，运行态巡检发现分布式网关地址不一致。次日配置批次已完成，但只有网关总项，无法单独核对原地址。固定两批复核仍显示当时的失败。滚动复核保留历史观测，在配置层标注 `newer_round_unmatched` 和 `not_verified`，该项不再计入已确认的当前异常。请固定原异常批次和新配置批次，核对同一对象的明细。即使配置通过，运行状态和业务结果仍需各自的证据。

对象标识缺失、同一来源有多个候选或原始记录存在歧义时，巡检与复核不会生成指向该对象的固定命令。先在授权范围内核验批次、区域和规则，再决定是否可以继续。

```sh
netops review --module fabric --fabric west --before "$OLD" --after "$NEW" --json
netops fabric review --fabric west --before "$OLD" --after "$NEW" --subject-key "$KEY"
netops review --case endpoint --pin "fabric=$OLD,$NEW,$KEY" --pin "swtele=$PREV,$CUR,$PORT_KEY" --json
netops review --case dns --pin "bam=$VIEW1_A,$VIEW1_B,$K1" --pin "bam=$VIEW2_A,$VIEW2_B,$K2"
```

脚本应区分省略参数和传入空值。空的模块、工单名或批次会报参数错误。工单 `--case` 与 `--module`、`--before`、`--after` 和 `--fabric` 互斥。`--pin` 只用于工单，每条写作 `模块=前批,后批,对象键[,basis]`，对象键是响应中的 64 位小写十六进制 `subject_key`。

BAM 和 Firemon 复盘时保留原动作中的 `basis`。例如 `netops review --case dns --pin "bam=$OLD,$NEW,$KEY,$BASIS"`。这会核对当时的判定条件。若关注清单的预期已改变，查看 `review_basis_changed`，请保留原结论另作复评。省略依据时按当前条件重评。Firemon 的判定时刻用于处理时段策略，证据时效依然按本次复核时间计算。

两批必须属于同一模块，按先后顺序固定。工单只读取 `--pin` 列出的来源，最多六个对象。同域可以分别固定不同对象。批次找不到时核对 `result.reports[].requested_before` 和同一条报告的 `requested_after`，对象缺失时查看 `requested_subject_key`。不会自动改用其他批次。键只用于筛选，每次重新授权。MCP 可在同一授权环境中用 `netops_review` 的 `case` 与 `pins` 数组重放，不能假设 CLI、不同身份或不同密钥产生相同对象键。

脚本先读顶层 `status`。下面各字段都位于 `result` 对象内。先核对 `reports[].gaps`、`current_failures` 和 `service_not_verified`，再核对 `items[]` 里的 `configuration`、`runtime`、`service`。每层分别记录观测时间、依据和缺口。`observed_status` 是历史观测，`change` 是该检查项的变化。即使是 `resolved`，业务也可能仍为 `not_verified`。此时按 `verification_steps` 核对已有的同目标端到端结果。缺少时交接为待验证。当前六域都没有可直接关联的此类业务回执。单次结果中的计数按复核项统计，不表示独立设备数或受影响用户数。

未匹配任何项目时不能证明健康。存在来源缺口时优先返回 `partial`（退出 1），其中仍可有已确认异常。否则有异常为 `findings`（3），业务待验证或没有匹配为 `needs_review`（4）。用相同参数与 `--cursor` 读取下一页，范围或证据变化后从第一页重查。

MCP 总览只显示本次获权的来源。Fabric 与 Wireless 支持设备范围，SWTele、BAM、Firemon 需要整环境读取权限，Baseline 还要求敏感读取权限。个人 MCP 没有配置持久身份密钥文件 `GATEWORK_IDENTITY_KEY_FILE` 时，重启后请重新取得对象键。

## 把巡检对象交给下一班

巡检与复核页的 `result.handoffs[]` 标出可交接明细。`item_index` 对应本页 `result.items`，`action_index` 对应顶层 `next_actions`，两者都从零开始。`mode=fixed` 复核原对象和原批次，`latest` 另查后续证据。缺少映射的行可能只有原生 `next_action`，不要按两个数组的位置配对。

先确认报告范围和批次，再取 `next_actions`。终端展示首条固定复核命令，`--json` 按本页优先级列出最多 10 条固定复核。确认异常优先，其次是差异，再到有证据引用、可唯一定位的待核项。待核项仍保留 `unknown` 和 `incomparable`，复核入口不表示已确认故障或恢复。没有两份原生批次、对象身份不明或重复、仅缺测时，跳过该项。若要逐项交接，请使用 `--limit 10` 分页并携带 `--cursor` 续读。

每条固定复核保留原生 `before`、`after`、`subject_key` 和 `rule`。Fabric 保留已知区域，总览动作同时带 `module`。脚本应先检查数组是否为空，按返回的操作名和参数调用，避免把风险评估 ID 当成采集 ID。以下例子演示从 Fabric 总览取原批次和对象。巡检和复核都用 `--fabric` 指定区域。

```sh
netops patrol --module fabric --fabric west --failures-only --json
netops review --module fabric --fabric west --before "$A" --after "$B" \
  --rule "$RULE" --subject-key "$OBJECT" --json
```

当其他周期存在更新回执时，`newer_cadence_available` 提醒值班员关注采样差异。它不会修改首屏原有的比较批次、统计或退出码。若其他周期覆盖首个对象需要的维度，数组末尾会额外提供一条同对象最新复核。它保留对象键、规则和区域，省略 `before` 和 `after`，需单独调用。更新回执不保证采到了这个对象，不能直接用于核销。

本机 CLI 使用环境和对象范围内稳定的选择器。MCP 的对象键还受调用身份与授权策略约束。切换身份、策略或默认临时身份的 stdio 会话后，原键可能失效。`pinned_object_unavailable` 时自动跟进停止。若提供 `manual_reselection`，由接班人用自己的权限在指定的原批次、规则及区域内查找候选，逐一比对可见线索后再使用新键。缺少原始批次或无法唯一匹配时保留待核。切勿省略限定条件重查全域，或改用最新一批代替。
