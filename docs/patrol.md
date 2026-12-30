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
