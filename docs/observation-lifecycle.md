# 运维证据的查询、补采与历史迁移

## 从旧流程迁移

继续读取 `gatework.operation.v2` 外壳。机器调用加 `--json`，先检查 `status` 和 `issues`，再使用 `result`、`evidence`、`next_actions`。权限或证据不完整时保留缺口。人读输出用于终端，不要让脚本拆分对齐后的列。

|业务意图|新入口|语义|
|---|---|---|
|查看各设备最新值的出处|`netops evidence 模块.current`|只读元数据。不同维度可指向不同批次|
|追溯原始依据|`模块.collections`、`模块.members`、`模块.model`|按固定批次和设备键读私有证据。缺数据时不借用其他批次|
|用新解析器重建|`模块.reproject`|Fabric、Wireless 支持，不改已有正式结果|
|重新取数|`模块.refresh`|显式选择设备，强制新采集，只读设备，发布本地批次|
|检查结论变化|`netops compare 模块 BEFORE AFTER`|对象级正式评估。不能仅凭两份配置判定问题已解决|

`current` 的 `attempt_id`、`attempt_at`、`status`、`source` 表示最近尝试。`collection_id`、`observed_at`、`observed_source` 表示有完整观测的证据。后者可能为空或更早。`fallback=true` 需报告历史回退，旧样本再发布不更新采样时钟。`current` 的非零偏移必须附带首屏 `result.revision`。优先按 `next_actions` 原样续页。收到 `revision_changed` 时丢弃已读页面并从第一页重新开始。固定批次用于重放，翻页版本只校验本次查询的一致性。`--dimension` 是采集维度，`--table` 是读取表名，两者不要求同名。

`check` 和 `locate` 对可见成员核验私有回执。出现 `identity_conflict` 时不把该成员的正式记录解释成已确认的健康、位置或转发结论。固定批次仍可按原始身份回放和调查。

检查当前状态时，`check` 同时校验批次完成时间和判断所引用的原始采样时间。基线使用 `freshness.running_config`，运行数据使用 `freshness.runtime`。出现 `stale_evidence` 或 `time_unverified` 时，保留原始判断和出处供调查，不能把旧的通过记录当作当前健康证明。`locate` 和 `path` 也会标出未来时间，先核对采集时钟再补采。

按 IP 查询交换机位置时，ARP 和转发表可以来自不同设备，要求同一批次、观测时差不超过 5 分钟。分页后的转发记录仍携带可用的 ARP 引用。出现 `swtele.mixed_collection` 时，可单独按 MAC 查转发线索，确认 IP 到端口的关系需同批补采两种能力。

`diagnose` 只有在确认无线客户端、VLAN、AP 邻居和交换机上联关系后才将该端口纳入基线判断。出现 `wireless.uplink_unverified` 时，交换机记录仅供独立核查。MCP 中的 AP 标识按控制器生成，关联、上联和路径使用相同标识。

## 日常操作

```sh
netops describe wireless.refresh --json
netops evidence wireless.current --environment lab --dimension clients --limit 20 --json
# 仅在返回 next_offset 时，使用同一份 result 的 next_offset 和 revision
netops evidence wireless.current --environment lab --dimension clients --limit 20 --offset "$NEXT" --revision "$REVISION" --json
wireless collect --environment lab --select id=ac1 --select id=ac2 --dimension clients --dry-run --json
netops evidence wireless.refresh --environment lab --select id=ac1 --select id=ac2 --dimension clients --json
netops evidence fabric.refresh --environment lab --select id=leaf-a --dimension bgp_evpn --json
netops evidence swtele.refresh --environment lab --select id=leaf-a --dimension cpu --dimension memory --json
netops evidence baseline.refresh --environment lab --select id=leaf-a --dimension configuration --json
netops evidence wireless.members --environment lab --collection-id "$W" --json
netops evidence wireless.model --environment lab --collection-id "$W" --device-key "$KEY" --table clients --json
netops diagnose 192.0.2.20 --environment lab --collection "wireless=$W" --collection "swtele=$S" --collection "baseline=$B" --json
netops compare baseline "$BEFORE" "$AFTER" --environment lab --json
```

`W`、`S`、`B` 取自各次回执的 `collection_id`。`KEY` 必须属于批次 `W`。判断变化使用两个不同的评估批次。选择与排除分别使用可重复的 `--select` 和 `--exclude`，禁止把空集当作全选。省略维度表示按提供者默认范围执行。Fabric 会带上配置依赖。SWTele 补采仅取原生设备，最多 50 台，多设备环境禁止补采全部。全量采集用相应模块的 `collect --all --dry-run` 先看目标与命令，再执行 `collect --all`。经授权的托管任务另走 MCP 批量流程。

联合诊断在一个域内固定一个批次。不把不同设备的 `current` 拼成同一批次。不同域的运行数据最大时差为 5 分钟，基线配置与接入观测的时差不得超过环境 `freshness.running_config`。固定批次回放仍校验这些相对时差，跳过相对于当前时间的过期检查。遇到 `mixed_collection` 或 `runtime_time_skew` 时检查受影响域，定向补采后重新传入完整批次集合。整改由人工执行，复验使用新批次。

## 历史保留与切换

托管环境写入该环境的 `config/environment.yml`。独立模式把同一段放到 `netops.yml` 的 `environments.lab` 下。

```yaml
history:
  config_versions: 3
  full_days: 7
  daily_days: 30
```

`netops history versions --select id=leaf-a --json` 按环境、设备身份和视图展示最近的变化，含当前版本。`config_versions` 必须为正整数。连续相同只更新确认时间，A → B → A 计为三个版本。Cisco 和 Comware 系列按已有平台规则计算比较摘要，未知平台逐字节比较。原始证据和固定批次回放保持原样。只有已完成且身份核验通过的实采配置参与比较。缺少物理采集标识、采样时间晚于批次完成或写入、复用、降级、空响应和失败均不占用变化名额。

纯配置批次可以按版本数回收。混合批次还受时间窗口和其他设备的保留要求约束。只要一个成员仍被使用，整批继续保留。外部引用须登记 `hold`。状态结果 `summary.capacity` 列出数据库、WAL、托管备份、可复用页、正文去重和额外批次占用。逻辑大小包含共享正文，不能累加当作磁盘用量。常规操作不会运行 VACUUM。确需缩小文件时先停写，在专用目录保存新备份，再执行 `netops history compact --environment lab --writers-stopped --backup "$PRIVATE/before-compact.sqlite"`，压缩前后均核验完整性。

每项按显式命令行参数、环境配置、默认值的顺序取值，要求 `1 <= full_days <= daily_days <= 36500`。CLI 的 `history status`、`rehearse`、`prune`、`maintain` 和 MCP 的只读 `netops.history.status` 共用解析器。结果的 `policy_source` 分别标记三项来源为 `flag`、`environment` 或 `default`。长期维护进程执行前重新核对环境、路径、策略和来源，变化时跳过回收，需重新预览并重启维护进程。修改配置本身不会启用清理。

升级时先更新所有读取此严格配置的二进制，再添加可选的 `history` 块。重新预览以获取 `retention-v7` 摘要。身份冲突的观测不再挤掉最近有效值或每日样本。回退时先停维护和写入，移除旧程序不识别的 `history` 块，恢复同一时间点的私有备份及外部引用。旧程序仅用于离线复核，禁止用旧轮替规则处理新数据。

以下命令作用于一个已有环境的私有 SQLite。旧版布局按[迁移说明](netops-cli.md)归档，无法校验的历史只读隔离。先在独立根目录演练，禁止让旧写入端继续操作已切换的环境。建议暂存空间能容纳私有备份、两个演练副本和 SQLite 工作文件。备份含敏感正文，使用只有所有者能访问的目录。

1. 盘点所有写入者、后台任务、正式报告、计划、审计与外部工件。暂停旧写入，备份同一时间点的整个环境、服务状态和配置。记录旧记录的批次 ID，准备独立副本。不要直接复制运行中的 SQLite 主文件而遗漏 WAL。
2. 新库使用私有索引 v3，旧库只读兼容。先停止全部写入，在副本执行 `netops history index --environment lab --dry-run`。核验预览摘要和引用后，用 `netops history index --environment lab --apply --digest HASH --writers-stopped --backup "$PRIVATE/before-index.sqlite"` 备份、核验并升级。保留 v2 已确认版本和首次时间。用 `netops history pending` 查看迟到且归属不明的证据及整批占用。内部保护不可通过普通 release 释放。
3. 在副本演练回收及恢复，核对结果、正式判断及固定批次回放。切换所有写入者并登记正式环境的外部引用。无法确认时停在只读预览。
4. 手工执行时必须使用当前预览的 `summary.digest` 和全新文件名。候选集、引用或候选正式判断变化导致摘要失效时，重新审查。无候选不执行删除。自动任务需单独启用。

```sh
netops history status --environment lab --json
netops history verify --environment lab --json
netops history holds --environment lab --kind job --limit 100 --offset 0 --json
netops history hold --environment lab --collection-id "$B" --kind report --owner "$REPORT_ID" --json
netops history rehearse --environment lab --backup "$PRIVATE/rehearsal.sqlite" --json
netops history prune --environment lab --dry-run --json
netops history prune --environment lab --apply --backup "$PRIVATE/before-01.sqlite" \
  --digest "$DIGEST" --writers-migrated --references-verified --json
```

默认 `--full-days 7 --daily-days 30`，按 UTC 滚动计算。近七天保留全部，之后至第三十天每设备、每维度、每天保留最后有效采样所在整批。最新有效证据、最近尝试和失败、当前配置、未完成批次、有引用的批次优先保留。仅无其他引用的正文可释放。摘要里的字节数为可回收正文量，SQLite 可能留空页复用。SWTele 台账、日汇总和无线漫游等专用历史继续按领域周期管理。

自动维护可由系统定时器执行单次任务，也可每个环境启动一个常驻进程。按环境把天数写在相应任务的启动参数里。常驻日志写入 stderr。

```sh
netops history maintain --environment lab --once --writers-migrated --references-verified --json
netops history maintain --environment lab --schedule "15 3 * * *" --writers-migrated --references-verified
```

自动备份位于私有数据库同级的 `.retention/lab/before-prune.sqlite`。若存在 `pending.sqlite` 则停止下一轮。先核查上轮是否提交，保存待查副本并验证后再恢复调度。手工备份与演练副本不参与覆盖。中断的批量任务以 `job` 和任务 ID 持有引用，用 `netops history holds --kind job --owner "$JOB_ID" --json` 对照任务回执核查后，对确定不再需要保护的每个批次执行 `netops history release --environment lab --collection-id "$ID" --kind job --owner "$JOB_ID"`。已结束任务的回执只记录当时的批次，长期依赖请另行登记引用。

回滚时停止所有写入和轮替进程，隔离失败现场，恢复同一代环境目录与私有备份，清理与恢复代不匹配的 WAL 只能在隔离副本中进行。先执行 `history verify`，再抽查固定批次及引用，确认无误后启动与备份匹配的一套写入端。

`holds` 只在本机列出私有引用，支持按批次、类型和引用方精确过滤，返回 `next_offset` 时可翻页。切换前重新预览，旧摘要已失效。即使候选未变，修改保留天数也需重新确认。出现未知外键依赖时先梳理外部引用及迁移方式。

`locate` 以设备和产生位置的能力查找证据。只刷新 CPU 时仍可看到原转发表。该表重新采集为空、失败，或后续批次缺少范围证明时，不会从旧位置推出当前连通性。显式 `--collection` 仍固定单一批次，Fabric 的 IP 与端口互证必须保持同批、同设备和同路由域。

## Fabric 分域查询和评估版本

使用同一批次限定路径的两端。`netops diagnose SOURCE --to DESTINATION` 接受相同的路径范围。两端可分别传 `--src-region`、`--src-vrf`、`--src-vlan`、`--src-vni` 及相应的 `--dst-*` 选项。

```sh
netops path 192.0.2.5 198.51.100.7 --environment lab --collection fabric=BATCH --src-region dc1 --src-vrf blue --src-vlan 101 --dst-region dc2 --dst-vrf blue --dst-vni 500102 --json
netops compare fabric EARLY LATE --environment lab --before-evaluation-id OLD --after-evaluation-id NEW --json
```

比较时若每批只有一个版本，可省略两项评估 ID。多版本必须成对传入，系统核对批次归属。同一批次允许比较不同评估。当前风险关闭要求恢复凭据在 15 分钟内，过期、时钟异常和证据缺失均需复核。通过 `netops evidence fabric.risk.compare` 可进一步查阅历史判定和证据引用。所有示例都只读固定证据。

## 跨域预检与契约发现

`netops suite status --json` 不要求初始化环境。先查 `result.operations` 中的能力，再用 `netops describe swtele.refresh --json` 查看参数。多个目标和维度可以重复传递，示例为 `netops evidence swtele.refresh --select id=a --select id=b --exclude site=lab --dimension cpu --dimension memory --json`。查询 `current` 的下一页同时提供上一页的 `--revision` 和 `--offset`，保留原选择器和维度。

`netops diagnose 192.0.2.1 --collect --select site=west --json` 按缺口分别预览。普通域同步上限为 64 台，SWTele 为 50 台，执行并发最多 8。清单不明、权限不足、无匹配、身份变化、全量或任一模块超限时，预检不发起设备连接。全量选择仅在单设备清单中精确点名时可同步执行。查看 `result.collection_previews` 给出的受控任务入口，或缩小选择范围。原有 findings 不降级。实际执行时再次校验目标，后续网络故障可能形成部分成功，应以各批次凭据为准。

## 同步补采的时间和能力检查

- 实时诊断以及补采后重查对照同一个查询时钟。时间缺失或晚于当前时钟时报告 `time_unverified`。固定批次回放不套用当前时钟的过期判断，仍检查同批和关联时间窗口。
- 四域的合法空预览为 `ok` 和 0 个目标。用于同步采集和托管派发时，空范围仍然无效。`unsupported_capability` 表示本地驱动或请求能力不适配。必需域只要有一个未通过，所有域均不派发。检查 `result.collection_previews`，修正平台或缩小范围后再预览，不可自动转为全量任务。
- 历史维护改用 `retention-v7`。已有计划必须重新生成。校验完整回执和覆盖后才按权限裁剪，混合回退保留为尝试。恢复与回收对照批次实际包含的成员和关联明细，备份不全时拒绝删除。
