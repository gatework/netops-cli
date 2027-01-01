# netops-cli

[日常巡检与值班交接](docs/patrol.md) 从 `netops patrol` 开始，按域核对证据缺口、规则命中、影响和变化。

| 值班任务 | 从这里开始 |
| --- | --- |
| 接班，查看各业务的检查结果 | `netops patrol` |
| 查看无线巡检结果 | `netops wireless patrol` |
| 查 IP 或 MAC 的位置 | `netops locate 192.0.2.10` |
| [用户报慢或无法接入](docs/diagnose.md) | `netops diagnose 192.0.2.10 --symptom slow` |
| 已获授权，只知道用户账号 | `netops diagnose --account demo-user --symptom connect` |
| 排查接入异常 | `netops diagnose 192.0.2.10` |
| 复核选定设备上次保存的检查结果 | `netops check --select site=hq` |

以上命令均读取本地记录。可加 `--environment lab` 切换环境。

用 `netops baseline status --pending` 查询待验设备。对已登记、完成配置与业务复查且已持久化的 NTP 整改，用 `netops baseline change --verify-runtime REGISTRATION_ID --offline` 核对已有时钟观测并保存回执。多台设备须指定 `--device-key`。配对不唯一时同时指定 `--configuration-id` 和 `--runtime-id`，不会触发采集。工单由人工关闭。

用 `netops baseline check --offline --save shift-001` 固定报告，再用 `netops baseline issues list --from shift-001` 查看未结偏差，`netops baseline issues gaps --from shift-001` 排查缺证。使用配套 Baseline 候选版本。脚本仍可用 `netops evidence baseline.findings --report shift-001 --json` 获取原子数据。

接班时用 `netops baseline issues reports` 找到报告，再用 `netops baseline issues handoff --before morning --after evening` 核对新增、持续、缺证和待复验项。追加 `--json` 获取结构化结果。后次通过仍需独立配置证据复验。

值班复核用 `netops review --case endpoint`、`--case dns` 或 `--case monitor`。先核对授权范围和证据缺口，再按对象交接配置、运行和业务结论。详见[复核与固定工单](docs/patrol.md#下一班怎样复核)。

## 首次配置与定时采集

`netops settings defaults --templates` 显示所有起步模板。显式执行 `netops settings init --environment prd` 写入带注释的项目设置、环境设置、清单、模块参考文件和仅含注释的设备凭据文件。已有文件保留。编辑清单、配置可信主机及私有凭据后，执行 `netops settings validate --all-environments`。

默认查询离线。快速指标和终端定位复用 30 分钟，其他运行态 120 分钟，配置 48 小时。项目计划默认关闭，使用独立的同档周期。预览只需在 `environment.yml` 的 `collect.modules.swtele` 下添加 `schedule: {enabled: true, select: [site=lab]}`。

```sh
netops schedule plan --json
netops schedule status --job swtele.fast --json
# 按需在 gatework.yml 设置 schedule.enabled 为 true，核对设备范围后选一种方式执行。
netops schedule run --once --job swtele.fast
netops schedule run
```

前台循环等到下个 UTC 时隙才运行，Ctrl-C 退出。环境内同一时刻只允许一个调度进程，变更任务配置后须重启。普通查询、设备变更、历史回收与定时采集单独授权。

## 离线运行检查

一条命令只回答一个问题。设备键限定环境内的一台设备。查询时间同步时无需端口。时钟和认证沿用下文的固定批次或 `--current` 互斥选项。上联要求显式的前后两批 SWTele 数据。

```sh
netops clock-check --environment lab --device-key "$KEY" --current --json
netops access-check --environment lab --device-key "$KEY" --port Gi1/0/1 --current --json
netops uplink-check --environment lab --device-key "$KEY" --port Gi1/0/1 \
  --previous-id "$BEFORE" --runtime-id "$AFTER" --json
```

| 命令 | 消费字段 | 判定边界 |
| --- | --- | --- |
| clock-check | `sync_observation`、`source_comparison`、`runtime.offset_ms` | 只有明确的系统状态可判同步。偏移缺失与零值不同。无法比对的名称与 VRF 需要复核 |
| access-check | `authorization_observation`、`method_comparison`、授权、失败及待定数 | 仅回放已有 IOS Auth Manager 摘要回执。未见会话保留缺口，不扩大在线采集 |
| uplink-check | `counter_assessment`、`crc_delta`、`input_errors_delta` | 两批须在同设备保留历史中相邻，五个维度完整。增量为十进制字符串，缺证时省略，两个计数可能重叠 |

先检查 `status` 与 `issues`，再按 `result.next_step` 复核。所有操作仅访问本地证据。成功结果不验证端到端服务。

## 单端口配置与运行对照

在同一环境中离线核对一个物理端口。通过 `netops evidence baseline.members` 和 `netops evidence swtele.members` 找到同一个设备键。批次均须独立采集并通过身份核验。用 `--current` 从本地索引选择，或显式固定两批证据。

```sh
netops port-check --environment lab --device-key "$KEY" --port Gi1/0/1 --current --json
netops port-check --environment lab --device-key "$KEY" --port Gi1/0/1 \
  --configuration-id "$CFG" --runtime-id "$RUN" --json
```

使用配套 Baseline 版本时，`port-check` 和 `access-check` 还可用配置模型或问题诊断返回的物理接口 `object_key`。同时指定两份已授权的独立批次。此方式与 `--port`、`--current` 互斥。只有原批次中可以唯一定位的对象才会参与联查，运行观测不得早于配置观测。接口别名冲突、对象缺失或证据不足时保留未知。

```sh
netops port-check --environment lab --device-key "$KEY" --object-key "$OBJ" \
  --configuration-id "$CFG" --runtime-id "$RUN" --json
netops access-check --environment lab --device-key "$KEY" --object-key "$OBJ" \
  --configuration-id "$CFG" --runtime-id "$SESSIONS" --json
```

结果的 `selection` 标记 `pinned` 或 `current`。后者只查该设备的配置和接口维度。若最新尝试失败、复用历史、迟到或与回读索引不符，保留可信侧事实并报告缺口。只有查到的批次才返回 ID。保存这对 ID 后可按第一份证据复盘。

`admin_comparison` 对照配置与实测管理状态，`link_observation` 只说明链路。时间跨度超过五分钟、来源不可信或跨越任一侧变更时，核对 `issues` 和 `next_step`。本操作不连接设备、不销项，`service_recovery` 恒为 `not_verified`。

## 基线原子问答

从交接班开始时，先取正式报告目录中的 `report_ref`。下例 `BEFORE`、`AFTER` 对应两份不同报告，`GROUP` 取自本次汇总的 `group_ref`。续页保留全部筛选项，使用 `--revision` 和 `--offset` 传回查询版本与 `next_offset`。

```sh
export GATEWORK_ENVIRONMENT=lab
netops evidence baseline.report.list --json
netops evidence baseline.risk.compare --before-ref "$BEFORE" --after-ref "$AFTER" --state new --severity high --json
netops evidence baseline.findings --report-ref "$AFTER" --group-by site --json
netops evidence baseline.findings --report-ref "$AFTER" --group-ref "$GROUP" --state open --json
netops evidence baseline.gaps --report-ref "$AFTER" --group-ref "$GROUP" --json
```

核对正式标准和单项整改时用同一份报告。设备键和问题 ID 取自该报告，关联对象须由操作员确认。

```sh
netops evidence baseline.standard.explain --report-ref "$AFTER" --device-key "$DEVICE" --rule ntp.servers --json
netops evidence baseline.finding.repair_preview --report-ref "$AFTER" --device-key "$DEVICE" --finding-id "$FINDING" --json
netops baseline check --snapshot "$SNAPSHOT" --policy proposed.yml --impact --offline --json
```

巡检若提供 `baseline.findings` 后续查询，保留 `--patrol-ref`、设备键、规则和原采集批次。找不到原对象时需核对批次与策略。

明确要求最近两份时才使用 `baseline.report.list --latest`。范围一致且次序唯一时才会建议比较。生成时间只决定目录顺序。比较结果包含可比设备检查项数量，`observed_pass` 仍需独立复验。

单设备动态检查可在 `baseline.assess`、`baseline.findings` 和 `baseline.gaps` 上使用 `--view compact`。读取结果时兼顾页级公共设备和证据引用。后续查询或诊断传回 `--assessment-ref`，保留同一固定配置、设备和规则范围，遇到 `assessment_changed` 时重新评估。

先选定环境和固定证据。报告使用环境 `artifacts/` 下的相对名称。设备键取自同批次或同快照的成员。每条命令均可独立调用。

```sh
export GATEWORK_ENVIRONMENT=lab
netops describe baseline.assess --json
netops evidence baseline.rules --limit 10 --json
netops evidence baseline.rules --topic clock --platform h3c --json
netops evidence baseline.members --snapshot-id "$SNAP" --json
netops evidence baseline.assess --snapshot-id "$SNAP" --device-key "$KEY" --rule clock.timezone --json
netops evidence baseline.assess --snapshot-id "$SNAP" --device-key "$KEY" --rule nac.ports --objects --json
netops evidence baseline.findings --report audit --json
netops evidence baseline.gaps --report audit --json
netops evidence baseline.diagnose --report audit --device-key "$KEY" --finding-id "$ID" --json
netops evidence baseline.finding.recheck --report audit --device-key "$KEY" --finding-id "$ID" --snapshot-id "$NEW" --json
```

先解析 JSON 的 `status`、`issues` 和 `result`。有未结项或证据不完整时，退出码可能非零。分页时保持条件，传回 `--revision` 和 `--offset`。仅 `config_resolved` 表明对应配置已复验，业务恢复另验。

网络设备运维命令行工具。命令 `netops` 负责配置、清单、备份、采集、脚本下发
和拓扑流程。`tftp-archive` 提供配套的 TFTP 文件核验与归档服务。设备连接与
厂商命令交互由 `net-connector` 提供，批处理、存储和拓扑能力复用 `netops`。

## 迁移到 NetOps v2

布局 v4 将配置和运行数据收在 `~/.gatework`。可设置 `GATEWORK_HOME` 整体搬迁。首次运行 `netops settings init --environment lab`。已有旧配置时先运行 `netops settings migrate --from-config "$HOME/.gatework" --dry-run`，旧库只用原工具查看。常用命令保留人读输出，`--json` 使用 `gatework.operation.v2`。单独保存启动配置须先用 `change --plan --kind save --snapshot ID` 生成计划，再由人工确认。见[运维说明](docs/netops-cli.md)。

## 常用查询

```sh
netops diagnose 192.0.2.20 --select site=hq --json
netops locate 192.0.2.20 --json
netops path 192.0.2.20 198.51.100.8 --select site=hq --json
netops check --select site=hq --json
netops describe wireless.health.collect --json
netops describe --module fabric --task 维护
netops evidence fabric.workflow --task status --environment lab
netops export -o observations.sqlite
```

`locate` 和 `check` 可用 `--collection ID` 查看历史，文本提示可复制的翻页命令。位置记录可能来自不同控制器和时间，过期记录只说明当时的情况。位置为空时核对目标、设备范围和采集记录，不能据此判定离线。

`locate` 找到直接无线关联时，复制“复核同批无线接入”的命令，按当时的记录复核。若有多个 Fabric 范围，按候选区域、VRF 和 VNI 选择“限定范围”命令。`diagnose` 可继续查看同批无线诊断，多控制器候选按控制器分别核实。只复查无线时缺少交换机证据，上联仍待核实。需要同时核对有线接入时，直接运行 `netops diagnose 192.0.2.10`，或显式指定多个来源的批次。

### 交换机、端口和检修

只有终端地址时先用 `netops locate 192.0.2.20`。同一地址跨站点或转发域时，先按返回的候选范围重查，例如 `netops locate 192.0.2.20 --site west --vlan 100`。同一 MAC 出现在不同 VLAN 时不跨 VLAN 关联。没有 VLAN 的历史观测以及缺少站点或 VRF 的跨设备记录只能作为线索。需要复现原查询时保留环境、采集 ID 和范围。

已知交换机时，可直接评估一根链路、整个聚合口或整机检修。下面的命令只读已发布台账。

```sh
netops swtele impact core01 --port GE1/0/1 --maintenance --vlan 100
netops swtele redundancy core01 --port Bridge-Aggregation1
netops swtele dependencies core01 --direction downstream
netops swtele impact core01 --maintenance
netops swtele review --before "$OLD" --after "$NEW" --json
```

省略 `--port` 会推演整机退出。按输出的 `--batch` 查看同批证据，必要时加 `--detail`，用 `--compare` 指定较早批次。剩余链路线速不保证可用带宽。离线结果不能证明业务可达或代替停机批准。缺证时先看限定范围的 `collect --dry-run`，实际补采需要单独授权。

交接时用 `netops swtele review` 核对交换台账。需要固定批次时，将 `OLD` 和 `NEW` 分别替换为检修前后的台账 ID。交接记录应列出未覆盖的设备与端口，业务恢复需另行验证。

## Firemon 变更交接

使用 `netops describe firemon.search --json` 核对当前提供方声明。访问查询由 `firemon search --snapshot ID --src 10.0.0.5 --dst 198.51.100.20 --service tcp/80 --strict --no-design --json` 执行。需要按前提推断时，人工查询可以省略 `--strict`。

用 `netops change --show PLAN_DIGEST --environment lab --json` 查阅已登记的计划。Firemon 方案申请执行时，套件只返回 `requires_operator` 和所属环境，退出码为 4。运维人员应核对原始审批与设备现状，再在 Firemon CLI 填写 `CONFIRM_DIGEST`。分段审批另行填写 `--confirm-scope`。未知的操作状态按执行失败处理。

netops-cli v0.13.0 使用 Firemon v0.32.0。查询、变更和工单复核升级到 v5。切换前保留原库和回执，使用原版本核实在途执行。重新导入或采集配置，并按模型 20 重建待审批计划。详见 [Firemon 接口迁移](https://github.com/gatework/firemon/blob/v0.32.0/docs/cli-json-v2.md)。

## 按批次查看证据

`netops evidence` 与 MCP 使用相同的操作、权限效果、返回 schema 和分页。命令行参数名用连字符，JSON 字段用下划线。支持 swtele、fabric、wireless、baseline。默认显示便于阅读的摘要和查询提示，`--json` 输出结构化结果。下面的 ID 和设备键从上一步结果取得。

```sh
netops evidence fabric.collections --environment lab --limit 5 --json
netops evidence fabric.members --environment lab --collection-id ID --json
netops describe fabric.model --json
netops evidence fabric.model --environment lab --collection-id ID --device-key KEY --table nve_vnis --json
```

使用 `--before` 传递批次页的 `next_before`，成员与模型使用 `--offset` 传递 `next_offset`。查询不会访问设备。只有明确执行 `netops evidence fabric.refresh --environment lab --select id=leaf-a` 才会为所选目标新建批次。所有域均可额外传 `--exclude`。复查先前结果时保留原 ID。旧数据缺少逐命令证明时返回 `receipt_unverified`，不会假定当时采集成功。

### 无线控制器与终端

无线排障可以先查看当前维度，再将选定批次和设备键传给 `wireless.model`。结果按条件取交集，继续翻页时保留所有条件。只读查询不会触发补采。

```sh
netops evidence wireless.current --environment lab --dimension clients --json
netops evidence wireless.ap.check --environment lab --collection-id "$BATCH" --device-key "$AC" --json
netops evidence wireless.config.aps --environment lab --collection-id "$BATCH" --device-key "$AC" --json
netops evidence wireless.config.services --environment lab --collection-id "$BATCH" --device-key "$AC" --json
netops evidence wireless.radio.check --environment lab --collection-id "$BATCH" --device-key "$AC" --ap-key "$AP" --radio-id 1 --json
netops evidence wireless.service.check --environment lab --collection-id "$BATCH" --device-key "$AC" --target "$BSSID" --json
netops evidence wireless.model --environment lab --collection-id "$BATCH" --device-key "$AC" --table controller --json
netops evidence wireless.model --environment lab --collection-id "$BATCH" --device-key "$AC" --table clients --mac 0200-5e10-0001 --ip 192.0.2.10 --json
netops evidence wireless.model --environment lab --collection-id "$BATCH" --device-key "$AC" --table radios --ap-key "$AP" --radio-id 1 --min-usage-percent 70 --json
```

### 只在本次查询重建

```sh
netops evidence fabric.reproject --environment lab --collection-id ID --device-key KEY --table segments --json
netops evidence wireless.reproject --environment lab --collection-id ID --device-key KEY --table aps --json
```

先从相应领域的成员页取得同一批次的键。Fabric 支持 `segments`、`bindings`、`peers`，无线支持 `bindings`、`aps`。每组首项为默认表。保留 `result.parser_version`、`result.observations`、`issues` 与查询参数。继续翻页时仍用 `.reproject` 和同一批次。重建只读原始回执，不覆盖旧投影，也不会自动补采。

### 默认资源上限和可选总期限

例如 `GATEWORK_SERVICE_LIMITS=1 netops evidence fabric.refresh --environment lab --select id=leaf-a`。命令和嵌套操作共用 5 分钟时限、总计 16 个连接、每地址 2 个连接。采集原文每地址 128 MiB、单次请求 256 MiB，操作注册表的编码结果累计 32 MiB。直接向终端写出的普通 CLI 文本不经过注册表。普通 CLI 默认使用相同的连接和字节限额，设置 `GATEWORK_SERVICE_LIMITS=1` 额外启用 5 分钟总期限。

前台只读采集通过 `netops settings show --effective --json` 查看各模块额度。根配置的 `collect.parallel` 默认 50，环境的 `collect.max_parallel` 控制同机同环境合计。环境文件的 `collect.modules.<模块>.parallel` 是模块默认值。显式 `--parallel` 仅调整当前调用，服务、宿主和目标数量继续约束实际并发。使用 `netops jobs list --json` 查看队列、登录和回显计数。

可通过 `netops swtele collect --all --native-only --kind runtime --dry-run --json` 预览采集。独立工具和领域子命令共用 Go 入口。对于通用设备，`netops collect --select 192.0.2.1 --kind both --command 'show version' --dry-run --json` 同时预览运行配置与只读命令。只在批准的设备范围内执行。

## 终端到网关

用 `netops diagnose endpoint 192.0.2.71` 从接入和认证查到第一跳网关候选。提供 `--from` 与 `--until` 可分列事发与当前证据。详见[终端排障和交接](docs/endpoint.md)。

## 固定批次诊断

```sh
netops diagnose 192.0.2.20 --environment lab --to 198.51.100.8 --json
netops diagnose 02:00:5e:10:00:01 --collection wireless=W1 --collection swtele=S1 --collection baseline=B1
netops diagnose 192.0.2.20 --collect --select site=hq --exclude role=lab --json
netops compare baseline B1 B2 --environment lab --json
netops compare wireless W1 W2 --environment lab
```

把示例中的批次 ID 替换为 `result.collections` 返回的值。默认只读本地环境库，按模块一次性选定批次。指定任意 `--collection 模块=ID` 后只重放列出的来源，缺失时不回退。复查时保留原环境、筛选条件、目标和 VRF。显式历史查询检查观测之间的时间差，不按今天的时钟把历史判为过期。

诊断分别给出关联、授权 VLAN、交换机接入、配置基线和可选的转发分支。无线与有线衔接需要唯一终端、同一 MAC 和 VLAN、可验证 AP 邻居以及 5 分钟内的观测。授权会话必须有独立回执。基线只关联同一设备和匹配接口的 NAC、AAA 规则。存在转发表项不能证明实际报文已送达。

`result.steps` 的 `basis` 区分观测、推断和缺失，`result.gaps` 保留未核实事项，`evidence` 指向原始批次和观测。退出码 0 表示没有已知问题或缺口，1 表示证据不足或运行失败，2 表示参数错误，3 表示发现问题。已有问题时仍须查看缺口。运行观测时效取环境 `freshness.runtime`，基线配置取 `freshness.running_config`。终端定位取 `fast` 与 `runtime` 的较短值，配置默认 48 小时。

仅显式 `--collect` 才会在指定设备范围内调用需要补证的模块。须提供 `--select`，或显式提供 `--all` 覆盖 IPv4 和 IPv6 管理地址。二者互斥，均可附加 `--exclude`。补采强制请求新观测。SWTele 使用 `--native-only` 避免再次调起外部生产者。模块间可能读取同一台设备。不能同时固定批次和补采。产生补采时，JSON 同时提供 `previous_result` 和新的 `result`，原批次仍可重放。失败会记录 `collection_failed`，不会代入上次成功的 ID。

`compare` 读取两个明确指定的私有评估，按设备、规则和对象输出新增、持续、恢复与不可比较项。支持 baseline、wireless、fabric、swtele 的对象级判断。仅有原始采集或公开摘要时不能比较。MCP 调用需要跨域敏感读取权限。

[分维度查询、历史迁移和自动轮替操作手册](docs/observation-lifecycle.md)

## 本地构建

设备导出使用主 `net-connector` 的厂商规程。归档 worker 的 SSH 通道由此工具管理。

```sh
make build
./bin/netops collect --select 'site=hq role=access' --exclude 'hostname=LAB-*'
./bin/netops cache status
./bin/netops change --plan --kind deploy --snapshot "$SNAPSHOT_ID" --script ntp.txt
```

构建默认关闭工作区。正式依赖未对齐时，在包含 netparse 的并列仓库中运行 `python3 scripts/verify-modules.py`。使用 `--output 新目录` 保留九个二进制，`--check` 追加各仓候选的构建、vet 和竞态测试。临时依赖图仅用于联调。旧的 `--stage`、`--tidy`、`--jobs` 和单独指定连接器路径已移除，四库和两个入口放在同级目录。用 `GATEWORK_CONSUMERS_DIR` 指定含六个业务仓的父目录。正式验证时将它指向已迁移的真实业务仓并运行 `../netops/scripts/check-consumers.sh release`。

`netops evidence` 和 `diagnose` 使用相同的套件环境。未传 `--environment` 时先取 `GATEWORK_ENVIRONMENT`，再读 `gatework.yml` 的 `default_environment`，最后使用 `default`。各专业 CLI 沿用相同顺序。跨域核查请始终携带环境和批次。没有正向设备范围的诊断不生成可执行的补采建议。

聚合查询使用 `--environment`，拒绝会被忽略的 `--settings`、`--no-settings`、`--env-file`。操作日志默认关闭。可在根设置中开启 `logging.file.enabled`，按环境和模块额外写入轮转 JSONL。可设 `GATEWORK_LOG_LEVEL=info` 向标准错误输出 JSON 完成事件，也支持 `debug`、`warn`、`error` 和 `off`。事件只含操作名、随机请求 ID、状态、退出码和耗时等固定字段。业务输出仍写标准输出。命令已发送但回执写入失败时返回 4，先按执行 ID 复核，勿直接重试。

各仓库完成 `make build` 后，`python3 scripts/check-collections.py` 会在隔离的主目录中用本地 SSH 检查采集、回放、取消和备份互通。

共享清单和连接设置放在 `~/.gatework/environments/operator-network/config/environment.yml`。运行 `netops settings paths --purpose changes --json` 可横向核对各模块的变更目录。配置、命令与迁移方式见
[CLI 使用说明](docs/netops-cli.md)。

### 工单限时采样

普通读取保持离线。常规采集按项目和模块的独立开关运行，起步窗口为 30 分钟、120 分钟、48 小时。Fabric 风险恢复需要 15 分钟内的证据，无线漫游默认最多间隔 10 分钟。已有观测不足时，持有人工采集权限的操作员可以在前台启动一次专项采样。

```bash
netops schedule sample plan --environment lab --module swtele --ticket INC-001 --device sw01
netops schedule sample run --environment lab --module swtele --ticket INC-001 --device sw01 --confirm "$digest"
netops schedule sample status --environment lab --id "$run_id"
```

先检查预览给出的完整命令。运行时使用同一组参数及完整摘要。设备取自静态清单，重复传入 --device 指定 1 至 4 个不同 ID。SWTele 仅读接口、计数、速率和光模块，Wireless 读取关联、认证和 AP，Fabric 读取 vPC、接口和聚合成员。Fabric 每轮还需读取运行配置，启动时必须另加 --allow-running-config。

工单独立于常规定时开关。在第 0、5、10 分钟采样，第 15 分钟退出。启动后标准错误输出回执查询命令。Ctrl-C 可提前结束，进程重启不续跑。沿用环境并发、发布锁和失败退避。迟到一分钟的轮次跳过，不追补。范围或连接配置变化后重新预览。只有当同一新批次覆盖所有目标和所需维度，来源为本轮实采，才计为成功。采样结果不等于故障恢复。不要把 incomplete、missed、busy 或缺失的批次当成正常证据。回执按环境保存在 data/jobs/netops/samples，各文件最多三轮。MCP 仅提供只读的 netops.schedule.sample.status，不托管启动或中断。
