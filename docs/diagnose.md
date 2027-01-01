# 无线报障诊断

先向用户确认报障时间、当时使用的终端以及具体表现。在相同环境中运行下列命令即可读取已有观测，无需先找设备键或采集编号。

```sh
netops diagnose 192.0.2.10
netops diagnose 02:00:5e:10:00:01 --symptom slow
netops diagnose --account demo-user --symptom connect
netops diagnose 192.0.2.10 --to 198.51.100.8 --json
```

账号、IP、MAC 三选一。账号按大小写和完整值匹配，只用于本次授权范围内的无线身份解析。成功后用唯一 MAC 继续诊断。账号未找到、对应多个终端或控制器证据不全时，先复核账号和时间，或改用报障设备的完整 MAC。带有 IP 外观的账号也按账号处理。账号不会进入结果、建议命令或错误文案。直接输入的命令参数可能保留在本机 shell 历史，涉及敏感账号时优先使用终端 MAC。

| 报障现象 | 参数 | 先核实什么 |
| --- | --- | --- |
| 尚不清楚 | `--symptom auto`，默认 | 关联、认证、授权 VLAN、地址、上联及适用的基线 |
| 连接失败 | `--symptom connect` | 报障时关联、认证、准入限制和地址分配的先后顺序 |
| 网速慢 | `--symptom slow` | RSSI、链路评分、信道利用率和应用实测速率 |
| 频繁掉线 | `--symptom disconnect` | 离线和重连时间、AP 与控制器的链路及上联事件 |
| 漫游异常 | `--symptom roam` | 切换前后两个 AP 的时间、信号和重关联记录 |
| 地址异常 | `--symptom address` | 终端地址、授权 VLAN、租约、冲突记录和同期地址登记 |
| 目标服务不可达 | `--symptom unreachable --to 198.51.100.8` | 访问方向、路径、协议、端口、策略版本和应用请求记录 |

默认模式提供 `--to` 时按目标不可达处理。单次观测只能证明该次采集时的状态。没有吞吐量、连续时序或应用日志时，对应问题仍标为待核实。

## 掉线或漫游时先对齐时间

只有一份当前观测时，先确认用户所说的时间和时区。用户说“最近半小时”可以直接用第一条命令。已知起止时刻时使用第二条。无需查找批次 ID。

```sh
netops diagnose 192.0.2.10 --symptom disconnect --since 30m --select site=campus
netops diagnose 02:00:5e:10:00:01 --symptom roam \
  --since 2026-01-05T09:00:00+08:00 --until 2026-01-05T10:00:00+08:00
```

- `--since` 接受带时区的 RFC3339 时间或正时长，时长从 `--until` 倒推。终点默认是请求时刻。按原始命令观测时间左闭右开选取，JSON 返回 UTC 起止时间。复核时把这两个值原样传回，避免相对时间滚动。
- 单次最多 24 小时、100 个无线批次，按批次和控制器计算最多 2048 份成员回执。超限时缩短时段或用 `--select` 缩小范围。时段模式专查已保存的无线接入和匹配上联，不能混用 `--collect`、`--collection`、`--to`、VRF 或策略快照。不会用当前登记、基线或后来采集的状态补齐历史。
- 对照当前授权清单和当时的控制器身份。用 IP 或账号时，逐批核对终端表，身份冲突或覆盖不完整就停止拼接。直接指定完整 MAC 可以看已有的部分采样。任一轮缺失、时间不可比或存在多条冲突关联时，不推断切换。
- `window.samples` 按控制器终端表计数。`associations` 含发生切换的关联观测，已确认的主备副本单列于 `replicas`。`absences` 表示某台控制器的表中未见终端。`roams` 和 `reassociations` 是相邻可比采样之间的线索。`conflicts` 是读到的冲突记录条数，可能重复或早于本时段。`events` 最多返回 12 个带批次、设备键与观测时间的样本，优先保留切换线索，再按时间排列。计数覆盖整个所选时段。
- 只有失败回执时检查 `wireless.window_collection_failed`，先核对任务和管理网络。终端表不完整时不能判定整轮未见。认证、冲突或配置表的单独缺口见 `window.supplemental_gaps`。

### 终端再次出现，如何核实恢复

沿用 `netops diagnose 192.0.2.10 --symptom disconnect --since 30m`。先读“现象判断”和“下一步”，再查 `window.presence`。整轮指所选范围里的每台 AC 都有可比终端表。结果依据整个时段计算，不受 12 条展示限制。

| `state` | 能确认的事实 | 值班处理 |
|---|---|---|
| `consistent` | 每一轮都观察到关联 | 仍需查两次采样之间的事件 |
| `not_seen` / `first_seen` | 从未观察到关联，或时段开始时未见，随后首次出现 | 核对当时的设备身份和接入范围，查更早的在线时刻 |
| `absent_after_seen` | 曾观察到关联，随后连续整轮未见 | 从最后一次关联起查断开日志，不断言当前离线 |
| `seen_again` | 整轮未见前后，在同一 SSID 观察到关联 | 对照前后两次记录查断开和重认证日志，复测原业务 |
| `network_changed` / `network_unverified` | 前后 SSID 不同或无法比较 | 先确认报障网络，不能用新关联确认原网络恢复 |

`before`、`missing`、`after` 标记最近一段整轮未见前的关联、末轮未见、随后首次出现的批次和命令时刻。`missing_rounds` 是连续未见的轮数。没有可比较的完整轨迹时不返回 `presence`。

当终端再次出现时，优先核对该次关联和此后五分钟内的同批唯一在线认证会话。`wireless.window_vlan_match` 与 `wireless.window_vlan_mismatch` 只比较已知的接入和授权 VLAN。只有连接、地址或通用核查会把 VLAN 偏差列为候选原因。缺少会话不表示认证失败。`window.ap_echo` 在 AP 和隧道身份一致、运行时间连续时返回两次 CAPWAP 采样的计数增量，保活丢失只提供链路线索。

有完整未见记录时，联查随后首次关联，或只核对未见之前的最后一次关联。不能跨未见记录沿用旧端口。没有整轮未见时优先核对最近一次接入变化，否则取末次关联。在报障时段内、相差不超过五分钟的唯一 SWTele 批次核对 MAC、VLAN、AP 邻居与端口。AP 注册也须落在此次关联的核对时段内，其硬件地址须匹配邻居机箱地址，并确认本地转发。同名 AP 或缺失的注册信息不足以证明终端经该端口转发。`swtele.ap_port_up` 使用接口命令的实际采样时间。缺少端口状态时保留已核实的接入口。`wireless.service_recovery_unverified` 要求复测原业务，不能据一次关联、认证或 Up 状态关闭工单。

AI 先读 `symptom_assessment` 和 `next_steps[0]`。`unverified` 表示证据不足，`clues` 表示存在与报障相关的线索，`not_requested` 表示未指定现象。全局 `status=findings` 可能只反映同时存在的其他问题，例如授权 VLAN 不一致。不能用它确认掉线、恢复或根因。时段内无证据也不能推断用户一直在线或一直离线。

## 先核对控制器覆盖

例如一个员工账号同时登录手机和笔记本，站点有两台独立管理的 AC。若最新采集只有一台 AC 的回执，即使只查到一个 MAC，也不能认定它就是报障设备。命令输出会显示“所选清单 1/2 台 AC 有回执”。先查缺失 AC 的覆盖，或提供工单发生时使用的 IP 或 MAC。只有明确需要核实单台时才缩小范围。

```sh
netops diagnose --account "$LOGIN" --symptom connect --select site=campus
netops diagnose 192.0.2.10 --symptom disconnect --select site=campus --json
```

`controller_coverage` 表示本次无线身份判断的依据。`basis=inventory` 用当前清单、设备筛选及源区域核对控制器身份。`expected` 为预期数，`observed` 为本轮有回执的预期成员数，`verified` 为身份和时间可核对的终端表数。即使数量相等，额外设备或时间不可比较也会让 `complete=false`。`basis=unavailable` 表示缺少可核对的清单，不能从零计数推断现场没有 AC。

账号范围不足时保留 `wireless.incomplete_account_scope`，不填写 `target`。若已到的终端表均可核实、时间可比且已发现冲突，同时报告 `wireless.ambiguous_account`。显式 IP 或 MAC 对应的候选可见，但 `wireless.incomplete_controller_scope` 会阻止据此确认唯一关联、关联上联或排除故障。`next_actions` 优先提供最多三台待核实 AC 的 `wireless.coverage` 只读查询。回执可用不保证某个终端一定在线。

`basis=batch` 只描述显式固定批次内的选中设备，包含采集失败的成员。该判断不依赖今天的清单，也不表示站点当时所有设备都在批次中。补采后的当前诊断仍按清单验证，不能借用老批次补齐。

## 跟着证据复查

1. 先看“已确认”和“可排除”。有唯一无线关联只能排除该时刻未关联。授权 VLAN 相同时只能排除本次关联与授权 VLAN 不一致。
2. 再看“候选原因”和“影响范围”。核实终端所在 AP 后，需有同一 MAC、VLAN、AP 邻居、交换机端口和相符的时间方可关联上联。基线仅关联有证据的接入设备及适用接口。转发异常须核对接入交换机与 Fabric 的设备、端口、转发域和观测时间。一个终端的异常不会推算为整个 AP 或站点故障。
3. 按“下一步”核实用户报障时段，检查所有“待核实”项。主备控制器有多条候选且缺少可靠配对时，保留候选，停止对应分支归因。跨域运行观测时差超过五分钟时，暂停联合判断。

地址登记只在当前环境、完整授权、无设备或路由域筛选、且终端 IP 与 MAC 唯一可比时核对。登记不匹配时，需先核实地址复用和迁移。历史查询不会引入当前登记。

已知防火墙配置快照时，可单独核对一个 IPv4 方向和一项 TCP 或 UDP 目的服务。两端须提供不同的单播 IPv4 地址，策略快照和服务须同时指定，不能加设备筛选。允许或拒绝仅描述指定快照，仍须确认实际路径、生效版本和应用结果。

```sh
netops diagnose 192.0.2.10 --to 198.51.100.8 --service tcp/443 --policy-snapshot "$SNAPSHOT"
```

## 固定批次与补采

用 `--collection 模块=ID` 重放报告里的批次，可重复指定。任意来源被固定后，只读取列出的采集，不回退到其他批次。账号回放必须包含无线批次。显式指定的防火墙快照独立核对。

默认诊断只读。CLI 显式指定 `--collect` 并限定设备范围后才会进入只读补采预检。账号或指定症状的无线工单只允许补采无线证据，缺少其他域的关联不会触发跨域采集。固定批次与补采互斥。补采失败不使用旧成功批次补齐。

## AI 调用约定

原子操作为 `netops.diagnose`，对应工具 `netops_diagnose`。调用前检查当前授权下公布的参数。操作只读，不接受 `collect`。账号、地址登记和策略快照分别要求调用方明确授予对应的读取权限，账号还要求无线敏感读取授权。调用方不能通过参数自行授予这些权限。

```json
{"target":"192.0.2.10","symptom":"address","environment":"lab"}
```

结果沿用 `gatework.operation.v2` 外层结构，`result_version` 升为 2。迁移时保留原来的 `steps`、`collections`、`gaps` 和 `evidence` 读取逻辑，按版本读取新增字段。

- `symptom` 是实际采用的报障类型。
- `facts`、`exclusions` 和 `hypotheses` 分别列出事实、限于该时段及对象的排除项和候选原因。每条包含 `code`、`detail` 和可在 `evidence` 中核对的引用。
- `impact.scope` 为 `endpoint` 时只核实了单个终端，`unverified` 表示影响范围未确认。
- `next_steps` 是人工核查建议。执行补采前需要单独授权。已有异常时仍须同时报告 `gaps`。
- `steps` 中无线规则可返回 `level`。有实测数据时，链路质量步骤可含 `rssi`、`quality_score` 和 `channel_usage_percent`。缺失测量值不能按零处理，RSSI 为控制器正值读数。
