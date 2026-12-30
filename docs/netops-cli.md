# netops CLI

`make build` 构建 `bin/netops` 和配套 `bin/tftp-archive`。CLI 通过 net-connector 连接设备，
清单、缓存、并发、存储、配置解析、备份与受控变更复用 netops。
Cobra 负责命令树，业务调用组合 netops 的现有用例。

## BAM 主机变更交接

套件从 `bam-cli/operator` 读取操作声明。使用 `netops describe bam.host.add --json` 和 `netops describe bam.host.resume --json` 可查看参数。两项操作均为人工交接，保留域名、网段、视图、执行 ID 及用户显式传入的选项。套件不会自动申请地址、写 DNS 或部署。运维人员在原环境使用 `bam host` 预览，显式选择 `--apply` 写入并核验回执。部署另需 `--deploy`，可能一并发布其他待部署的 DNS 变更。

## 无线排障

本版支持 Wireless v0.32.0 的 21 项无线对象查询。用 `netops describe wireless.controller.list --json` 确认当前二进制提供该入口。可用 `netops evidence wireless.current --environment lab` 核对观测。

使用 Wireless v0.26.0 后，固定模型还支持控制器汇总表和七项可组合筛选。显式传入的零利用率下限仍是一项筛选，会排除未测量的射频。终端 RSSI 使用控制器的正值读数。保留同一批次、设备键、表和条件，将 `next_offset` 用作下一页的 `--offset`。SDK 可以从声明的模型参数生成等价的 `netops evidence` 命令。

```sh
netops evidence wireless.model --environment lab --collection-id "$BATCH" --device-key "$AC" --table controller --json
netops evidence wireless.model --environment lab --collection-id "$BATCH" --device-key "$AC" --table aps --ap-state unknown --json
netops evidence wireless.model --environment lab --collection-id "$BATCH" --device-key "$AC" --table clients --mac 0200-5e10-0001 --ip 192.0.2.10 --rssi-below 20 --json
netops evidence wireless.model --environment lab --collection-id "$BATCH" --device-key "$AC" --table radios --ap-key "$AP" --radio-id 1 --min-usage-percent 0 --limit 10 --json
```

`netops path` 和 `netops diagnose` 只用已验证的无线关联生成跨模块连接。另一台选中 AC 未采到终端、身份冲突、只有复用证据或时钟跨度过大时，保留局部诊断和缺口，禁止把唯一可见记录当作已确认的全局位置。

从 v0.24.0 起，可用 `wireless.collection.resolve` 按目标操作发现可用批次。仅采用 `recommended=true` 的批次，若存在多个候选或回退，请先核对时间和缺口。AP 编号可能跨控制器重复。即使限制一行，也要核对 `total` 和 `unique`。

```sh
netops evidence wireless.collection.resolve --environment lab --operation ap.list --json
netops evidence wireless.controller.list --environment lab --mgmt-ip 192.0.2.1 --json
netops evidence wireless.ap.list --environment lab --collection-id "$BATCH" --ap-id 3 --inventory-only --json
netops evidence wireless.ap.peers --environment lab --collection-id "$BATCH" --device-key "$AC" --ap-key "$AP" --json
netops evidence wireless.risk.summary --environment lab --collection-id "$BATCH" --confirmation needs_verification --json
```

也可先运行 `netops evidence wireless.controller.list --environment lab --json`，按终端维度的有效批次选取 `collection_id` 和 `device_key`。保留该次采样时间，检查最近尝试和回退标记。以下命令的变量取自查询结果。

```sh
netops evidence wireless.collection.resolve --environment lab --operation client.associations --json
netops evidence wireless.controller.get --environment lab --collection-id "$BATCH" --device-key "$AC"
netops evidence wireless.client.associations --environment lab --collection-id "$BATCH" --target 192.0.2.10
netops evidence wireless.client.diagnose --environment lab --collection-id "$BATCH" --target 192.0.2.10
netops evidence wireless.auth.sessions --environment lab --collection-id "$BATCH" --target 02:00:5e:10:00:01
netops evidence wireless.ap.list --environment lab --collection-id "$BATCH" --device-key "$AC"
netops evidence wireless.client.list --environment lab --collection-id "$BATCH" --device-key "$AC" --ap-key "$AP" --radio-id 1 --weak
netops evidence wireless.assessment.list --environment lab
netops evidence wireless.risk.summary --environment lab --collection-id "$AFTER" --confirmation needs_verification
netops evidence wireless.risk.list --environment lab --collection-id "$AFTER"
netops evidence wireless.risk.compare --environment lab --before "$BEFORE" --after "$AFTER"
```

以上查询不会联机。按 IP 诊断保留原始目标。多个 MAC 共用 IP 时不得取第一页首行当成唯一终端，认证查询需显式指定待核对的 MAC。AP 行的 `object.ap_key` 可用于 `wireless.ap.get`、`wireless.radio.list`、`wireless.bss.list`。用 `netops describe wireless.ap.get --json` 查看参数和输出。分页使用 `--limit` 和 `--offset`，每页默认 50 项，最多 100。续页沿用同一批次与筛选条件，偏移量取自 `result.next_offset`。风险对比选用两次巡检的批次，遇到不可比或缺证时保留原因。

## 交换机运行证据

先使用 `netops evidence swtele.collections --environment lab --json` 选择批次，再用 `swtele.members` 携带 `--collection-id` 确认设备键。查询模型时指定 `--device-key` 和 `--table`。批次号与 SWTele 台账的 `batch` 分开保存。

经授权后，`netops evidence swtele.refresh --environment lab --select id=leaf-a --json` 可补采指定设备。此入口强制原生采集，不能用 `--all`。诊断建议保留选择和排除条件。已固定历史批次时不建议改采当前数据。整网采集和定期巡检由运维人员用 `swtele collect`、`swtele watch` 执行。

## 定位、巡检与变更审阅

`netops locate` 按 IP 或 MAC 查询同一环境中的设备观测与 BAM 登记。`netops check` 按设备、规则和采集 ID 返回检查结果。两者默认读取本地数据库，缺证据时在 `issues` 说明原因。`--collection` 固定一次采集，适合复核当时的结论。BAM 登记带有独立的查询 ID、服务来源和配置 ID。定位与巡检每页默认返回 100 条，可用 `--limit` 调整到 1 至 1000 条。JSON 的 `pagination.total` 是符合条件的总行数，下一页使用 `pagination.next_offset` 作为 `--offset`。固定采集 ID 可保持翻页时的数据范围一致。

```sh
netops locate 192.0.2.20 --environment lab --json
netops check --select site=hq --exclude role=lab --environment lab --json
netops describe wireless.health.collect --json
netops change --show "$PLAN" --environment lab
netops change --verify "$ATTEMPT" --environment lab
```

`netops describe --json` 默认返回 25 项操作摘要。可用 `--module wireless` 或 `--task change` 缩小范围，再用 `--offset`、`--limit` 翻页。用 `netops describe netops.path --json` 读取一个操作的完整输入、输出和权限声明。以上查询都返回 `operation=netops.describe`。分页和筛选的 `result_version` 为 2，具名详情及 `--full` 为 1。单项详情、完整目录、分页筛选分别调用。独立的 `net-mcp` 进程通过 stdio 向 agent 提供相同的领域操作。设备下发由人工在所属专业 CLI 中确认执行。

### 先按问题进入 Fabric

面对“叶子交换机检修会影响哪些业务”，先确定待维护设备和授权区域。使用已有批次核对维护条件，看到多个候选时先确认区域和设备引用。维护任务不使用 VRF、VLAN 或 VNI。同一批次继续查询可避免把两次观测拼在一起。以下地址为文档示例。

```sh
netops describe --module fabric --task 维护
netops evidence fabric.workflow --task impact --help
netops evidence fabric.workflow --task impact --target leaf-01 --region west --allow-field hostname --environment lab
netops evidence fabric.workflow --task locate --target 192.0.2.20 --allow-field ip --environment lab
netops evidence fabric.workflow --task path --collection-id "$BATCH" --source-id "$FROM" --target-id "$TO" --environment lab
```

| 问题 | `--task` | 最少输入 |
| --- | --- | --- |
| 运行概况 | `status` | 可加 `--region` |
| 终端接在哪 | `locate` | `--target` 终端地址，或固定批次中的 `--target-id` |
| 两端为何不通 | `path` | 起点 `--source` 和终点 `--target`，也可分别换成批次内引用 |
| 维护影响 | `impact` | `--target` 设备名、管理 IP，或批次内设备引用 |
| 邻居是否异常 | `peers` | 可加 `--region` |
| 网关是否一致 | `gateway` | 可加区域和转发域 |

本地查询使用已配置的私有身份密钥，授权读取原值时显式声明 `--allow-field ip`、`--allow-field mac` 或 `--allow-field hostname`。可合并为 `--allow-field ip,mac`。引用需沿用用户、环境、授权范围和批次，避免把一个用户的引用交给另一个用户。查询不自动采集。确认对象并收到 `context_ref` 后可通过 `--context-ref` 续查原任务。保留相同环境、身份和字段许可，无须再带 `--task`、`--collection-id`，不能覆盖对象、区域、转发域和条数。一次只用一个游标。检修清单用 `--access-cursor`，补采建议用 `--refresh-cursor`，原始证据用 `--cursor`。未收到引用时，沿用原批次和查询条件。另行获得补采授权后，用新批次和 `--previous-collection-id` 重新核对。

```sh
netops evidence fabric.workflow --environment lab --allow-field hostname \
  --context-ref "$CONTEXT_REF" --access-cursor "$NEXT_ACCESS_CURSOR"
```

按问题找入口可用 `netops describe --module fabric --task 路径`，也可用定位、故障、布线、网关、邻居等关键词。专业入口保留。以 `netops evidence fabric.path.trace --help` 查看必填项和引用来源，以 `netops describe fabric.path.trace --json` 查看完整契约。

### 固定证据查询网络路径

`netops path` 接受两个 IPv4、IPv6 或 MAC 地址。默认在所选环境中按模块取包含匹配设备的最近采集。用可重复的 `--collection 模块=采集ID` 可重放报告中的同一组证据。显式指定后只查询列出的模块。设备范围使用 `--select` 和 `--exclude`，两端的路由实例分别使用 `--src-vrf`、`--dst-vrf`。

```sh
netops path 192.0.2.20 198.51.100.8 --select site=hq --environment lab
netops path 192.0.2.20 198.51.100.8 --environment lab --json \
  --collection "wireless=$AC_RUN" --collection "swtele=$SWITCH_RUN" --collection "fabric=$FABRIC_RUN"
```

用 `--src-region` 和 `--dst-region` 指定地区。地区与 `--select`、`--exclude` 同时生效。Fabric 和有线转发在本域各选一个覆盖指定地区的批次，不拼接不同地区的历史批次。固定批次不匹配时保留缺口。跨域证据不足时，先看首屏的判断和下一步，或读取 `result.diagnosis` 中的 `finding`、`conclusion`、`next`。再看 `impact` 的核对状态和 `reason`。已确认的异常跳、监控冲突和策略拒绝都是排查线索，仍须与应用请求核对。

报告在 `collections` 保存采集 ID，在各模块结果中保留无线控制器、AP 候选、有线转发分支和 Fabric 逐跳判定。`segments` 给出每段的来源、采集、成员和时间依据。`basis` 的 `observed` 表示实际采到的记录，`inferred` 表示根据配置、拓扑或 RIB 推断，`missing` 表示缺证。`junctions` 说明哪些端点能够跨模块关联。AP、交换机端口、VLAN、路由实例或观测时间缺少佐证时，报告保留已知分段和缺项。跨来源观测的最大时间差为 5 分钟。`evidence` 中的观测 ID 可用于 `netops export --evidence`。公开 SQLite 导出可供查询关联记录，完整重放设备回显使用私有备份。

操作 `netops.path` 的结果版本为 3。原有 `segments`、`junctions` 和分域结果保留。版本 2 的严格消费者需接受版本 3 和可选的 `result.impact`。有 Fabric 路径报告时逐项返回 `matched` 或 `pending`，只代表对应线索的核对状态。前者要求接入口、设备、MAC、VLAN、路由域及时间等证明一致。地址登记还要求已授权的同一时段唯一 IP 和 MAC 匹配。固定批次或带设备选择条件时不会引入当前登记。报告总状态沿用路径判定，不能据此认定业务恢复。

受管 HTTP 路径查询可按接入口核对已有监控记录。仅在另有读取授权、未指定历史批次且设备与接口唯一绑定时，按同一设备标识和观测时间窗查找本地联合记录，核对接口索引、主机、监控项和采样时间。端口状态与接入观测冲突时保留证据并提示复核。CLI、缺少绑定或没有可核查记录时显示监控待核。查询不会联系上游。

已知源和目的 IPv4、服务和策略版本时，可把命令扩展为 `netops path 192.0.2.10 198.51.100.20 --policy-snapshot SNAPSHOT_SHA256 --service tcp/443`。快照参数是同环境的 64 位小写十六进制摘要。服务限单项 TCP 或 UDP 目的端口，端口范围为 1 至 65535。两项须成对提供，不与 `--select` 或 `--exclude` 混用。不会检索其他版本或在线取数。

仅在可读取整份 Firemon 物理配置快照时，才按查询时间独立执行严格核对。脚本应读取 `impact` 中 `domain=policy` 的 `snapshot_decision`。`allow` 表示该版本放行，明确拒绝时为 `deny`，并报告 `firemon.snapshot_denied`。快照不可用、覆盖不全或无法明确判定时不返回决策，报告 `firemon.snapshot_unconfirmed`。在无转发观测时，仍可独立核对指定策略。快照判断不能证明实际经过哪台防火墙、当前访问状态或应用可用性。

`netops locate` 遇到多个转发域时显示候选范围，并在 `next_actions` 提供本页最多十项缩小范围的查询，保留原环境和已指定的批次。路径候选分别显示 `--src-`、`--dst-` 范围选项，远端学习记录单列。

`netops check` 的退出码按整个查询范围确定。已确认偏离时返回 3，缺测设备仍列在 `issues`。只有缺测时返回 1。翻页不改变结论，补采操作在 `next_actions` 中保留环境和设备选择范围。stdio 使用操作 ID 和 `arguments`，固定环境 HTTP 服务使用同一条建议的 `http.endpoint`、`http.tool` 和 `http.arguments`。跨模块 `change --show` 和 `--verify` 根据所选环境中记录的所有者执行；需要专业 CLI 下发时，JSON 的 `result.cli` 给出完整参数数组，退出码为 4。

Fabric 变更交接从 `fabric change --show PLAN_ID --environment 环境名` 开始。操作员先核实计划内容、执行归属和原审批，统一入口不会提供预填确认的下发命令。

## 环境配置、导出和新目录

用 `netops settings init --environment lab` 创建环境。在 `~/.gatework/environments/lab/config/environment.yml` 设置共享清单、连接和有效期。清单放在同级目录，凭据另行配置。

```yaml
inventory: lab-devices.yml
env_file: ../secrets/devices.env
freshness: {runtime: 2h}
```

环境数据库位于 `environments/lab/data/environment.sqlite`。公开导出的 SQLite 文件含 `v1_*` 视图，可用于 SQL 查询。原始会话、命令和设备输出仅随明确指定的私有备份导出。单条原文导出使用观测 ID 并校验 SHA-256。导出目的文件必须是新文件。

```sh
netops export --environment default -o observations.sqlite
netops export --environment default --evidence "$OBSERVATION" -o observation.txt
netops export --environment default --private -o private-backup.sqlite
```

加 `--json` 可读取操作名为 `netops.export`、结果版本为 2 的回执。原有 `result.file` 仍指向导出文件。`kind` 区分 `public_sqlite`、`private_backup` 和 `observation_text`。`environment` 来自数据库，`source` 是数据库环境名或原始观测 ID。`bytes` 和 `sha256` 可用于逐字节核对交付文件。

`issues[].code` 表示可重复匹配的原因，`device_key` 和 `collection_id` 标识受影响的成员和采集。消费 Fabric、SWTele 分域结果的脚本从 `issues[i].code` 取原因，从 `issues[i].device_key` 取受影响成员。

布局 v4 使用新目录，停止旧版写入后预览旧配置，归档旧根，初始化新根。历史只用原工具只读查看，缓存全部重建。运行 `netops settings migrate --from-config "$HOME/.gatework" --dry-run --json` 可检查文件去向、字段调整及冲突，命令不会安装配置或读取凭据内容。

共享库用设备 ID、管理地址、平台和逻辑视图识别设备。Fabric 与 Wireless 的环境离线读优先回放库中对应设备的采集。Baseline 和 Firemon 的离线配置读取会比较环境库与旧配置归档的观测时间，选取较新的已验证配置。显式指定的快照或批次按其原有身份回放。

独立工具仍会为固定批次和采集复用保存必要文件。NetOps、Baseline 和 Firemon 的配置批次供备份核验、差异比较和后续巡检使用。Fabric 可用采集目录执行 `--snapshot` 与 `--previous` 分析。Wireless 的定向探测与自动刷新使用按设备加锁的命令缓存。Swtele 在发布台账时保留逐设备回显和受控配置读取过程，供 `--max-age` 核验。NetOps 的运行命令采集在批次中保留逐条快照。

## 启动

```sh
bin/netops --help
bin/netops settings show --json
bin/netops settings defaults
bin/netops settings init --environment lab
bin/netops settings paths --purpose changes --json
bin/netops settings doctor --json
bin/netops settings validate --all-environments --json
bin/netops inventory list --offline --json
bin/netops collect --select site=hq --parallel 16
bin/netops collect --select 192.0.2.10 --command 'show version'
bin/netops backup plan --all --json
bin/netops collect --all
bin/netops collect --select 192.0.2.10 --command 'show version'
bin/netops cache import ./captures --environment lab
bin/netops cache status --environment lab
bin/netops snapshot list --environment lab
bin/netops snapshot show "$SNAPSHOT" --environment lab
bin/netops topology discover --environment lab --offline
bin/netops topology discover --environment lab --collect --max-age 10m
bin/netops change --plan --kind deploy --environment lab --snapshot "$SNAPSHOT_ID" --script-for h3c=ntp.txt --save --backup
bin/netops change --plan --kind topology --environment lab --snapshot "$SNAPSHOT"
bin/netops change --show "$PLAN" --environment lab
bin/netops change --apply "$PLAN" --confirm "$PLAN" --environment lab
bin/netops change --verify "$ATTEMPT" --environment lab
bin/netops backup export 192.0.2.1 --batch /path/to/batch --output saved.txt
bin/netops backup diff 192.0.2.1 --from /path/to/older --to /path/to/newer
```

设备筛选在连接前完成。单个表达式内，不同字段取交集，同字段的多个值取并集。多个 `--select` 取并集，随后排除所有匹配任一 `--exclude` 的设备。只写 `--exclude` 时，从当前清单开始排除。筛选为空时采集连接数为零。

```sh
bin/netops collect --select 'site=hq role=access vendor=H3C model=S51*' --exclude 'hostname=LAB-*'
bin/netops topology discover --select 'ip=192.0.2.10-192.0.2.30' --select 'ip=198.51.100.0/28' --exclude 192.0.2.17
bin/netops cache status --exclude 'site=hq role=lab'
```

`hostname=`、`vendor=`、`model=` 支持大小写无关的精确值和通配符。裸名称支持子串或通配符。管理地址可用 IP、CIDR 或首尾地址范围。离线筛选使用批次清单或采集回执中的设备身份。缺少型号、厂商等信息时，可用 `--inventory` 为拓扑快照提供真实设备身份。清单专用参数 `--hosts`、`--exclude-hosts`、`--name/--exclude-name`、`--model/--exclude-model`、`--vendor/--exclude-vendor`、`--platform` 可进一步缩小范围。

托管环境的 `collect` 使用 `--select` 或 `--all`，不接受 `--sample`。并发请求范围为 1 到 500，根默认 50。使用 `settings show --effective --json` 查看各模块额度、超时与时效。前台查询默认读取已有证据。使用 `--dry-run` 确认目标和维度后再采集。

`collect --command` 和 `collect --commands-file` 采集运行态回显，全部目标平台的命令必须
通过驱动只读判断才会打开会话。`change --plan --kind deploy` 必须提供 `--script` 或
`--script-for 平台=文件`。执行时要求计划绑定 `--snapshot ID` 中每台目标的配置摘要。缺少基线的计划仅供预览。现场配置变动会阻止发送。通用脚本只能记录下发确认与回读配置摘要，业务效果由操作者另行核实。空行与 `#` 注释忽略，其余按设备 CLI 原样发送，
没有本地 shell 解释。平台脚本优先于通用脚本。保存与备份按顺序进行，单设备阶段
失败后停止。`--stop-after-failures` 达到阈值后阻止新设备启动，已启动设备继续。
未启动的设备在逐台结果和批次汇总中均记为 `skipped`。脚本记录已接受数量与保存回执。
脚本下发始终关闭持久会话录像。凭据与敏感命令不进入诊断或报告。

`inventory list --offline` 读取环境清单或本地清单缓存。`inventory list --live` 刷新 Netdisco 来源。
`collect --kind both` 分别判断运行命令和配置的新鲜度。预览中 `max_age_by_dimension.commands` 和 `max_age_by_dimension.configuration` 列出各自上限，`max_age` 保留两者较短值。自动复用模式下，失败连接按环境、模块和设备退避，默认 2 分钟。跳过连接不延长窗口，显式 `--max-age 0` 可强制采集。普通查询保持离线。

`collect --command … --max-age` 只复用同一设备 ID、管理地址、平台和视图的运行态证据。
`backup export` 与 `backup diff` 核对备份用途、原文字节数和摘要，跨批次比较时还核对设备身份与视图。

拓扑支持 `--live`、`--offline` 和 `--snapshot ID`。固定 ID 来自 `cache import DIR`。
设置可指定默认 `snapshot`。显式 `--live` 启动本次采集，`cache status` 仍核对可刷新证据和最近备份。
`cache status` 列出所选清单成员，即使从未采到也有记录。备份缺失、字节损坏或运行态不完整会反映在结果和退出码中。

生成计划时固定目标身份、连接设置、并发和持久化选择。脚本原文保存在私有计划文件中。
`change --show PLAN` 显示每台目标使用的脚本命令数和摘要。脚本摘要采用解析后的命令字符串数组的紧凑 JSON 的 SHA-256。
`change --apply PLAN --confirm PLAN` 要求完整的 64 位小写十六进制计划摘要，每次执行有独立的 32 位执行 ID。
执行期间记录命令发送意图、已接受数量和保存结果。`--backup` 还保存实际配置字节及持久化回执。
拓扑写入前重读邻居与接口描述，写入后核对目标描述和未涉及端口。
`change --show ATTEMPT` 可离线查看原执行，`change --verify ATTEMPT` 只读回原设备。
脚本复核比对执行结束时的运行配置摘要，可证明该配置是否保持一致。任意 CLI 脚本的业务效果仍需对应领域检查。

### 受审部署附带保存

`change --plan --kind deploy --save` 还须提供 `--snapshot ID`。检查 `change --show` 的目标、快照、保存策略版本和每台设备的规程摘要。规程变化时原计划作废，重新规划和审阅。写入前预检规程，持久化发送意图后才可保存。拓扑规划既要求每项采集身份匹配，也不支持附带保存。外部导入的回显只可用于分析。需要正向证明时先显式只读采集。

## 独立保存

普通备份只读设备。`backup save` 和传输时附带的 `--save` 只给出迁移提示。受审脚本部署仍可在规划时显式选择 `--save`。需要单独保存启动配置时，先生成绑定所有目标配置基线和厂商保存规程的计划。

```sh
netops change --plan --kind save --environment lab --snapshot "$SNAPSHOT_ID" --select id=edge --json
netops change --show "$PLAN_ID" --environment lab --json
```

由运维人员核对设备、配置摘要和规程，再走上文的人工确认与执行流程。执行前重新检查基线并取得设备租约。若保存可能已经发送，先按执行 ID 复核，禁止自动重试。`running_verified` 仅表示运行配置回读一致。启动配置需要独立证据。

## 配置和凭据

默认根为 `~/.gatework`，可通过绝对路径 `GATEWORK_HOME` 整体覆盖。根设置文件为 `gatework.yml`。环境选择依次使用 `--environment`、`GATEWORK_ENVIRONMENT`、根设置的 `default_environment`、`default`。仅自动加载该环境 `config/` 中的文件。相对引用以声明文件所在目录为准，初始化保留已有文件。

环境内的 `cache/shared/` 存可刷新证据，`data/snapshots/shared/` 存固定证据集，`data/collections/netops/batches/` 保存批次与回执，`latest/backup` 指向已发布批次。`data/changes/netops/` 独立保存变更记录。旧版 `--collection-dir` 已停用。显式导出使用 `export -o FILE`。

凭据通过 `--env-file` 或环境的 `env_file` 引用当前环境 `secrets/` 下的文件。进程环境覆盖凭据文件。
凭据文件须为 0600。静态清单查询、使用静态清单的 `backup plan`（CLI 方式）、采集状态与公开配置预检只读取公开设置。
使用 Netdisco 缓存时，按来源、账号及可见范围配置独立的 `netdisco.cache_namespace` 或 `ND_CACHE_NAMESPACE`。`prefer` 的 `fallback_max_age` 只用于允许历史回退的读取。401、403、坏页、取消不会回退。过期清单仅供历史展示。刷新发现空数组会保留合法空集。实时采集不使用历史结果代替本轮数据。会话录像默认关闭，在凭据文件中设置 `EXPECT_RECORD=on` 可为支持录像的采集显式开启。

普通校验报告 `scope=selected`、当前环境和环境文件。在 v4 根下，`settings validate --all-environments` 返回 `scope=managed`，逐个检查环境设置、设备清单和已安装的各业务模块公开配置。它与 `settings doctor` 均检查落盘配置，忽略 `NETOPS_PARALLEL` 等临时业务覆盖参数。每个模块使用自己的文档校验器，MCP 只检查清单、端点格式及路径边界。检查不会读取服务令牌或建立设备会话。业务联通性与授权另行验证。

`settings paths --transfer --environment lab --json` 枚举环境公开配置及工件等应保留的路径，按源根计算相对位置。先停止所有写入，核对未决执行和租约，对每个 SQLite 库完成完整性检查与 WAL 检查点。凭据和服务安全数据库分开交付。维护窗口内完成恢复与抽查，避免两份副本同时执行变更。旧版配置只用 `settings migrate --from-config DIR --dry-run` 预览，遇到符号链接需人工核实。

`--settings FILE` 选择运行设置，`--no-settings` 只跳过可选模块配置。环境设置与设备凭据来源保持有效。`settings validate` 在本地校验静态清单的设备身份唯一性，或 Netdisco 数据源配置、平台和筛选规则。`backup plan` 会进一步读取清单，
并显示本次选中的目标。

```text
NETOPS_DEVICE_USERNAME=admin
NETOPS_DEVICE_PASSWORD=...
NETOPS_DEVICE_ENABLE_PASSWORD=...
NETOPS_DEVICE_IDENTITY_FILE=...
NETOPS_DEVICE_KEY_PASSPHRASE=...
NETOPS_H3C_USERNAME=...
NETOPS_H3C_PASSWORD=...
ND_USERNAME=...
ND_PASSWORD=...
ND_API_KEY=...
ND_DB_HOST=...
ND_DB_NAME=...
ND_DB_USER=...
ND_DB_PASS=...
NETOPS_ARCHIVE_PASSWORD=...
NETOPS_ARCHIVE_IDENTITY_FILE=...
NETOPS_REMOTE_PASSWORD=...
```

`NETOPS_<平台键>_*` 逐字段覆盖 `NETOPS_DEVICE_*`。托管环境在根文件配置 `collect.parallel`、`collect.device_timeout`、`ssh.login_timeout` 和 `ssh.command_timeout`。原 `NETOPS_PARALLEL`、`NETOPS_TIMEOUT`、`NETOPS_LOGIN_TIMEOUT` 已停用。可在环境文件覆盖公共默认。
其余 Netdisco 参数使用 `netdisco` YAML 节，直接采用 netops 的配置字段。

静态清单示例：

```yaml
# environments/lab/config/environment.yml
inventory: devices.yml
collect:
  max_parallel: 50
  modules:
    fabric: {parallel: 20}
    wireless: {parallel: 10}
ssh:
  host_key_policy: strict
  connect_retries: 1
```

`devices.yml` 使用一个符合 `inventory.File` 结构的 YAML 文档，每台设备的管理地址和 ID 均须唯一。

```yaml
defaults: {platform: h3c, site: hq}
devices:
  - {name: sw1, mgmt: 192.0.2.1, role: access}
```

SSH 默认为 strict。未指定主机密钥文件时，托管模式使用当前环境的 `config/known_hosts`。采集要求所选环境具有 environment.yml。首次连接需预先准备该文件或显式选择 `accept-new`。
受管入口拒绝 `replace`。旧算法仅可在配置中显式开启。
仅认证前连接失败可重试，每个登录密码只发送一次。跳板机通过显式 jump_host 配置，
不解释系统 ssh 配置或 ProxyCommand。

## 结果与制品

`collect`、普通 CLI 备份和只读回显采集在 stderr 显示完成数、成功、失败、进行中数量和耗时。备份中已跳过和待核实的设备分别计数。成功时 stdout 打印一次采集目录；部分失败时显示逐设备报告路径。`--details` 展开逐设备结果。
`collect --details` 的交互终端面板还会列出登录、采集及落盘阶段、并发和耗时最长的设备；重定向时显示逐设备进度。
`--quiet` 隐藏进度，结果及报告路径仍写 stdout。`--format json` 与 `--json` 选择相同的结果格式。自动化可用 `netops --json --quiet collect --select site=hq`，这两个选项也支持写在子命令之后。
机器输出使用 `schema=gatework.operation.v2`，一次写一份 JSON。先核对 `operation`、`result_version` 和 `request_id`，再读 `status`、`result`、`issues`、`evidence` 和 `next_actions`。领域生命周期另看 `state`。批次 report.json 是持久化记录，结构独立于终端输出。
成功退出 0，部分成功、失败或拒绝退出 1，参数错误退出 2，检查发现问题退出 3，待复核或需人工处理退出 4，中断退出 130。可能已发出设备命令时优先退出 4，按原执行 ID 复核。
每个目标都有状态、稳定 failure.Code 与原因；没有把设备回显作为错误文本。
部分结果、退出失败、取消与文件持久化状态会保留。输出失败使批次不完整。

CLI 备份调用 ops.Backup，同时保存本批 Session.Config 原文；netops 的规范化去重不会
让本批导出误读旧原文。配置备份文件名为 `hostname-IP.txt`，清单记录观测时间、字节数与 SHA-256。
export/diff 只读明确批次并校验摘要；不自动选择“最新批次”。Cisco/Comware 文本差异
调用 ops.Compare 并遮蔽密码；其余格式只报告内容摘要变化，二进制不强行解码。

成功策略：selected 允许明确筛选与抽样跳过；strict 要求清单条目全部成功；verified
仅适用于 TFTP，要求独立服务端证明和本地持久化。空执行批次不是成功。
退出码采用 netops term：0 成功，1 失败/部分完成，2 参数/配置问题，3 显式 `backup diff --fail-on changed` 命中，4 变更待核实，130 中断。

## TFTP 归档与迁移

`backup plan --method tftp` 先检查目标平台与参数，`backup tftp` 再预检
归档端并执行设备上传。`tftp.server` 是设备使用的上传主机。
`tftp.verification_root` 可填写本地绝对路径或 `ssh://user@host/absolute/path`。
SSH 目标使用配套的 v3 worker，路径由 `tftp.worker` 设置。
`bin/tftp-archive --help` 显示专用接收目录和恢复用法，`--version` 同时显示软件版本与归档协议版本。升级前先结束旧批次，为 v3
指定独占接收目录，并按服务器架构安装配套二进制。

核验模式记录设备回执、服务端摘要、本地持久化和收尾结果。服务端已归档
的文件在收尾后保留。固定文件名失败时会隔离该文件。确认所有在途上传
已结束后，可在归档端用 `tftp-archive --root <目录> --recover <文件名>`
解除隔离。远程 SCP/FTP 导出基于设备回执。

旧 netman 用户可用 `settings defaults` 查看新配置结构，将原有设备与归档
设置映射到 `ssh`、`netdisco` 和 `tftp`，按上文重命名凭据环境变量后
运行 `settings validate`。自动化按 `gatework.operation.v2` 读取结果。

拓扑描述的读写能力由 NetOps SDK 的设备平台配置决定。H3C、Cisco 和 Hillstone 有描述
变更支持，Huawei、Junos 可读取，PAN-OS 仅发现邻居。无相应能力的目标
显示 `unsupported`。实际平台能力以命令预览和逐台报告为准。

### 自动化调用的参数边界

`--json` 可以显式传入 Go 布尔值，例如 `--json=1` 或 `--json=TRUE`。同一选项重复时取最后一次有效设置，因此 `--json --json=false` 在参数错误时仍走文本输出。`--json` 和 `--format` 的最终设置冲突时返回用法错误，只要任一选项请求 JSON，错误也用 JSON 表示。`--` 之后的参数以及 `-o`、`--settings` 等选项的值不参与格式判断。例如 `netops export -o --json` 中的 `--json` 是输出路径。

选择设备的条件仅在创建计划时生效。调用 `netops change --show`、`netops change --verify` 或对应 MCP 工具时不得再传 `select`、`exclude`。前者接受 64 位计划摘要或 32 位执行 ID，后者只接受 32 位执行 ID，均使用小写十六进制。原执行范围和调用者当前权限仍会受到检查。环境名为 1 至 64 个 ASCII 字符，以字母或数字开头，其余字符可包含字母、数字、下划线和连字符。批次 ID 使用单独的约束。

日志按 `request_id` 匹配 stdout 文档，`status` 为操作结果，`delivery_failed` 表示输出是否失败。机器输出短写可能使 JSON 无法解析，普通命令报告安全诊断 `operation_failed`。若变更已送达，应按回执提示先核查原执行。

## Fabric 固定批次查询

先在授权的 Fabric 本机运行 `fabric risk scan --environment lab --collection-id BATCH --json`。这会为缺失索引的批次补建私有索引，并准备本地身份密钥。也可预先设置 `GATEWORK_IDENTITY_KEY_FILE`。使用同一用户、环境和密钥进行后续查询。

```sh
netops evidence fabric.object.resolve --environment lab --collection-id BATCH --kind switch --json
netops evidence fabric.risk.list --environment lab --collection-id BATCH --limit 20 --json
netops evidence fabric.fact.list --environment lab --collection-id BATCH --subject-id OBJECT --fields up,asn --json
netops evidence fabric.collect.preview --environment lab --collection-id BATCH --subject-id DEVICE --dimension nve_vnis --json
netops evidence fabric.evidence.explain --environment lab --collection-id BATCH --evidence-id REF --json
netops evidence fabric.risk.compare --environment lab --before EARLIER_EVALUATION --after LATER_EVALUATION --json
```

以上原子操作使用同一次采集的对象 ID。`DEVICE` 取自 `fabric.object.resolve --kind switch` 返回的设备 ID。预览仅列出目标引用、数量和所需维度，不连接设备。精确检索名称、IP 或 MAC 时用 `--allow-field hostname`、`--allow-field ip` 或 `--allow-field mac` 声明确有权限查看的字段。

下一页只增加或替换 `--cursor`，不要改变操作、页长或筛选值。检查 `status`、`result.coverage`、`result.gap_count` 和 `result.findings`。批次 ID 与评估 ID 用途不同。无线 `risk.compare` 的 `--before` 和 `--after` 使用批次 ID，Fabric 的同名操作使用评估 ID。通用 `netops compare` 使用批次 ID，多版本时需另传 `--before-evaluation-id` 和 `--after-evaluation-id`。读取缺证不触发设备访问。

### 固定审核版本与独立合规结果

在 Fabric 本机完成审核版本的登记与激活。新采集绑定当时的版本和内容摘要。历史批次没有绑定时报告缺证。以下命令只读取固定证据，沿用同一授权环境和字段集合。

```sh
netops evidence fabric.reference.list --environment lab --collection-id BATCH --json
netops evidence fabric.baseline.evaluate --environment lab --collection-id BATCH --subject-id DEVICE --json
netops evidence fabric.baseline.explain --environment lab --collection-id BATCH --subject-id DEVICE --json
netops evidence fabric.intent.drift --environment lab --collection-id BATCH --subject-id DEVICE --json
netops evidence fabric.region.evaluate --environment lab --collection-id BATCH --previous-collection-id OLDER --region west --json
netops evidence fabric.path.trace --environment lab --collection-id BATCH --source-id ENDPOINT_A --target-id ENDPOINT_B --json
netops evidence fabric.risk.recheck --environment lab --before EARLIER_EVALUATION --after LATER_EVALUATION --subject-id OBJECT --rule-id RULE --json
netops evidence netops.fabric.compliance --environment lab --fabric-collection-id BATCH --baseline-collection-id BASE --subject-id DEVICE --json
```

`netops.fabric.compliance` 单独汇总独立 Baseline 的既有评估，不会触发巡检或替换 Fabric 判定。多版本时指定 `--evaluation-id`。关联要求两个固定批次的设备身份相同，配置回执可验证，正文一致，观测时间差在环境的配置时限内。检查 `result.fabric`、`result.baseline` 和 `result.baseline_counts`，结合 `issues` 解读未知、豁免或缺证。保留两处判定来源。

单机只读补采前先用 `fabric.collect.preview` 检查目标和维度，获得授权后执行以下命令。配置维度会一并读取。使用返回的新批次复核，保留原批次作对照。

```sh
netops evidence fabric.refresh.one --environment lab --collection-id BATCH --subject-id DEVICE --dimension vpc --json
```

原 14 个 Fabric 原子操作的结果升级为第 2 版，新增操作的结果为第 1 版。以 `netops describe` 和 `result_version` 为准。回退时停用新增工作流，恢复配套旧二进制和升级前的私有库备份副本。

### Fabric 采集质量与补采复核

```sh
netops evidence fabric.collection.quality --collection-id ORIGINAL --limit 20
netops evidence fabric.retry.review --previous-collection-id ORIGINAL --collection-id SUPPLEMENT
```

两项查询仅读取获权历史证据。核对 `quality.members` 的核心命令、可选 VRF 和维度缺口，按游标继续读取。手工指定的历史补采保留来源未知提示。命令补齐不自动关闭设备风险。组补采由 Fabric 本机 CLI 或获权的托管网关执行，统一证据查询不会连接设备。
