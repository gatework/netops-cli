# Changelog

## [Unreleased]

## v0.18.1（2026-12-27）

- 固定 Baseline v0.23.1，将大批量复验的暂存目录绑定到当前环境。保留 v0.18.0 的证据选择器、查询权限和 JSON 接口。

## v0.18.0（2026-12-27）

- 通过 `netops evidence` 提供 Baseline 固定证据巡检、逐对象评估、风险分页、单项诊断、缺证、比较与复验。只在明确指定一台设备并具备配置采集权限时使用 `baseline.refresh.one`。
- 保留原有命令、无线与 Fabric 证据查询。使用 `--json` 读取状态、引用和分页版本，版本变化后从第一页重新查询。

## v0.17.0（2026-12-27）

- `netops evidence wireless.model` 支持按 MAC、IP、AP 关联键和状态、射频编号、实测利用率下限、信号阈值筛选。保留显式零值、分页和固定批次。
- `path` 和 `diagnose` 检查无线关联的控制器范围、身份和采样时间。缺证时保留局部诊断，避免生成未经核实的跨域路径。
- 接入 Wireless v0.26.0 和 NetOps v2.7.0。原有对象查询和 JSON 输出协议保持不变。

## v0.16.0（2026-12-27）

- `path` 和 `diagnose --to` 可分别指定两端的区域、VRF、VLAN 和 VNI。固定评估比较支持成对版本号，过期的恢复证据不会触发当前关闭。
- 接入 Fabric v0.31.0 和 NetOps v2.6.0，保留 `gatework.operation.v2` 和 `--json`。
- `netops evidence` 新增 Fabric 固定批次对象、事实、关系、风险、证据下钻与离线预览入口。

## v0.15.0（2026-12-27）

- 通过 `netops evidence` 提供无线控制器、AP、射频、终端、认证和风险复验查询。保留既有证据命令和选择器。

## v0.14.0（2026-12-27）

- `netops evidence` 统一提供当前证据、批次回放和定向补采。`netops compare` 可对照四域已保存的判断。保留 `gatework.operation.v2` 和 `--json`。
- 联合诊断每域固定同一批次。跨域运行数据允许时差从 30 分钟收紧至 5 分钟，配置证据按独立有效期校验。
- `netops history` 支持核验、保护引用、预览和维护。默认近 7 天保留全部，之后到第 30 天按设备、能力和日期保留有效证据。先在副本演练，全部写入端升级后再启用自动回收。

[采集契约和迁移说明](docs/observation-lifecycle.md)

## v0.13.0（2026-12-27）

- 增加初始化、用途与模块过滤、离线诊断、全环境校验、迁移预览和 `settings paths --transfer`。默认搬迁清单排除凭据和独立安全状态。
- 保存计划绑定相对路径、设备身份与信任文件，搬迁后可复核原回执。私有摘要不进入 MCP 公开操作。
- 统一六个业务模块的设置入口，保留 `gatework.operation.v2` 和人工确认要求。

**目录切换要求**：默认根为 `~/.gatework`，可通过 `GATEWORK_HOME` 选择全新绝对路径。先停止旧写入者并保留只读副本。用新版 NetOps CLI 执行 `netops settings migrate --from-config DIR --dry-run --json` 预览配置。重新部署凭据并重建缓存，旧记录只用原工具查看。参阅[布局和迁移步骤](https://github.com/gatework/netops/blob/v2.4.0/docs/layout-v3.md)。

## v0.12.0（2026-12-26）

- SWTele 默认复用固定证据。授权补采限定明确设备范围，缺失指标保留已核验值，返回 `partial`。整网采集、长期巡检由运维人员在本地完成。
- 服务限额由 net-connector/bootstrap 提供。独立保存和下发后保存写入可复核的设备回执，未决时禁止自动重试。

- `settings validate --all-environments` 可离线检查候选文件中的每个环境。普通校验显示生效范围。禁止对过期清单发起新会话。
- 部署附加保存须提供快照、冻结逐台规程、核对发送回执。移除拓扑附带保存。外部回显不足以批准拓扑变更。

- 接入 netops/v2 和 gatework.operation.v2，隔离新数据目录。更新配置加载、采集限额、缓存状态和错误回执。
- 移除旧数据迁入和备份时保存设备的路径。单独保存使用 `change --plan --kind save --snapshot ID` 和人工确认。见[运维说明](docs/netops-cli.md)。

## v0.11.0（2026-12-26）

- 升级至 Firemon v0.30.0。查询、变更和工单复核采用 v5 契约。旧模型的待执行方案需重新生成并审阅。
- 人工交接沿用提供方的命令声明，保留目标环境。Firemon 的确认摘要及适用的范围摘要由操作者独立填写。
- 缺失或无法识别的业务状态返回非零退出码，便于自动化调用方停止后续处理。

## v0.10.0（2026-12-26）

- 最低构建版本统一为 Go 1.27.0，CI 使用 Go 1.27.x。预编译包仅提供 macOS arm64 和 Linux amd64。

## v0.9.0（2026-12-26）

- `netops evidence` 新增 `fabric.reproject` 和 `wireless.reproject`。使用 `--collection-id` 和 `--device-key` 指定已有批次与设备，可按表分页只读重建观测，无需连接设备。
- 设置 `GATEWORK_SERVICE_LIMITS=1` 可为一次命令启用 5 分钟总时限、16 个总连接和每个管理地址 2 个连接的限制。单设备回显、整次采集和编码结果的默认上限分别为 128、256 和 32 MiB。
- 升级至 Firemon v0.28.2。旧模型快照需重新采集或从原文导入，写入前重新生成并审阅计划。
- 发布包提供 macOS arm64、Linux amd64 和 Linux arm64 版本。

## v0.8.0（2026-12-26）

- 新增 diagnose、describe 和 evidence 入口。默认从本地证据诊断。显式补采需要指定范围或 --all，新批次独立保存。
- 对齐四域查询与 BAM 操作，校验环境和回执，标明缺失或矛盾的证据。执行交付失败保留不确定状态。
- 升级至 netops v1 后保留原工具读取旧库，按环境重新采集。不要重放在途变更。详见[使用说明](README.md)。
