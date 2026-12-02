# netops CLI

`make build` 构建 `bin/netops` 和配套 `bin/tftp-archive`。CLI 通过 net-connector 连接设备，
清单、缓存、并发、存储、配置解析、备份与受控变更复用 netops。
Cobra 负责命令树，业务调用组合 netops 的现有用例。

## 启动

```sh
bin/netops --help
bin/netops settings show --json
bin/netops config defaults
bin/netops config init
bin/netops config check
bin/netops inventory list --json
bin/netops collect --select site=hq --parallel 16
bin/netops collect --select 192.0.2.10 --command 'show version'
bin/netops backup plan --all --json
bin/netops collect --all
bin/netops collect --command 'show version' --platform cisco_ios
bin/netops deploy plan --script-for h3c=ntp.txt
bin/netops deploy apply --script-for h3c=ntp.txt --save --backup --yes
bin/netops topology discover
bin/netops topology plan
bin/netops topology apply --yes
bin/netops backup export 192.0.2.1 --batch /path/to/batch --output saved.txt
bin/netops backup diff 192.0.2.1 --from /path/to/older --to /path/to/newer
```

设备筛选在连接前完成。单个表达式内，不同字段取交集，同字段的多个值取并集。多个 `--select` 取并集，随后排除所有匹配任一 `--exclude` 的设备。只写 `--exclude` 时，从当前清单开始排除。筛选为空时采集连接数为零。

```sh
bin/netops collect --select 'site=hq role=access vendor=H3C model=S51*' --exclude 'hostname=LAB-*'
bin/netops topology discover --select 'ip=192.0.2.10-192.0.2.30' --select 'ip=198.51.100.0/28' --exclude 192.0.2.17
bin/netops collection status --exclude 'site=hq role=lab'
```

`hostname=`、`vendor=`、`model=` 支持大小写无关的精确值和通配符。裸名称支持子串或通配符。管理地址可用 IP、CIDR 或首尾地址范围。离线筛选使用批次清单或采集回执中的设备身份。缺少型号、厂商等信息时，可用 `--inventory` 为拓扑快照提供真实设备身份。清单专用参数 `--hosts`、`--exclude-hosts`、`--name/--exclude-name`、`--model/--exclude-model`、`--vendor/--exclude-vendor`、`--platform` 可进一步缩小范围。

`--sample` 是每平台数量，`--all` 取消抽样。默认并发 4，普通备份不抽样；TFTP
默认每平台 5 台。`--parallel` 上限为 netops 的 500。

`collect --command` 和 `collect --commands-file` 采集运行态回显，全部目标平台的命令必须
通过驱动只读判断才会打开会话。`deploy plan/apply` 必须提供 `--script` 或
`--script-for 平台=文件`。空行与 `#` 注释忽略，其余按设备 CLI 原样发送，
没有本地 shell 解释。平台脚本优先于通用脚本。保存与备份按顺序进行，单设备阶段
失败后停止。`--stop-after-failures` 达到阈值后阻止新设备启动，已启动设备继续。
未启动的设备在逐台结果和批次汇总中均记为 `skipped`。脚本记录已接受数量与保存回执。
脚本下发始终关闭持久会话录像。凭据与敏感命令不进入诊断或报告。

清单和拓扑查询默认读取已保存的数据。`inventory list --collect` 刷新清单来源。
`collect --command … --max-age` 只复用同一设备 ID、管理地址、平台和视图的运行态证据。
`backup export` 与 `backup diff` 核对配置备份的用途、字节数和摘要。比较两个批次还会核对设备身份与视图。
`topology plan --collect` 读取所选设备的邻居及配置，`topology plan --snapshot DIR` 使用指定快照。
拓扑 apply 在下发前重新采集并核对邻居与描述指纹，
使用 netops change/ops.Deploy 和 journal；计划过期、接口不明确或 HA 不可写时拒绝。
变更需要终端输入 RUN 或显式 `--yes`；这个确认不授权应答未知设备问题。

## 配置和凭据

发现顺序为 `--config`、`NETOPS_CONFIG`、启动目录 `netops.yml`、
`~/.gatework/netops.yml`。只加载一个文件。公开设置优先级：参数、进程环境、YAML、
默认值。YAML 路径相对配置文件，参数路径相对启动目录。初始化不覆盖现有文件。
默认采集入口为 `~/.local/share/gatework/netops/latest`。`collect` 默认采集运行配置备份，将版本保存在 `configs/`，`backup/` 指向带 SHA-256 回执的配置批次。指定 `--command` 或 `--commands-file` 后采集只读命令回显，写到 `runtime/`。`GATEWORK_COLLECTIONS_DIR` 可将这两者一起移动到 `<公共根>/netops/latest`。默认位置兼容旧的 `netops/archive` 与 `netops/snapshots`。批次审计仍写入 `~/.local/share/gatework/netops/runs`，可用 `--collection-dir` 或 `NETOPS_DIRECTORY` 指定其他位置。

凭据文件查找顺序为 `--env-file`、与配置同名的 `.env`（如
`~/.gatework/netops.env`）、配置目录中的 `.env`。进程环境覆盖凭据文件。
凭据文件须为 0600。静态清单查询、使用静态清单的 `backup plan`（CLI 方式）、采集状态与公开配置预检只读取公开设置。
Netdisco 使用来源身份定位缓存。设备采集支持在凭据文件中设置 `EXPECT_RECORD_*` 控制会话录像。

`--settings FILE` 与 `--config FILE` 均选择运行设置，`--no-settings` 跳过设置和凭据文件的自动发现。`config check` 在本地校验静态清单的设备身份唯一性，或 Netdisco 数据源配置、平台和筛选规则。`backup plan` 会进一步读取清单，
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

`NETOPS_<平台键>_*` 逐字段覆盖 `NETOPS_DEVICE_*`。公开环境变量包括
`NETOPS_DIRECTORY`、`NETOPS_INVENTORY`、`NETOPS_PROTOCOL`、`NETOPS_TIMEOUT`（如 2m）、
`NETOPS_PARALLEL`、`NETOPS_HOST_KEY_POLICY`、`NETOPS_KNOWN_HOSTS`、`NETOPS_JUMP_HOST`、
`NETOPS_TFTP_SERVER`、`NETOPS_TFTP_ROOT`、`ND_URL`、`ND_CACHE_MODE`。
其余 Netdisco 参数使用 `netdisco` YAML 节，直接采用 netops 的配置字段。

静态清单示例：

```yaml
# netops.yml
inventory: devices.yml
parallel: 4
ssh:
  protocol: ssh
  host_key_policy: strict
  connect_retries: 1
```

`devices.yml` 使用一个符合 `inventory.File` 结构的 YAML 文档，每台设备的管理地址和 ID 均须唯一。

```yaml
defaults: {platform: h3c, site: hq}
devices:
  - {name: sw1, mgmt: 192.0.2.1, role: access}
```

默认 SSH strict；首次连接需预先准备 known_hosts 或显式选择 accept_new。
replace 必须显式指定专用 known_hosts；旧算法仅可在配置中显式开启。
仅认证前连接失败可重试，每个登录密码只发送一次。跳板机通过显式 jump_host 配置，
不解释系统 ssh 配置或 ProxyCommand。

## 结果与制品

`collect`、普通 CLI 备份和只读回显采集在 stderr 显示完成数、成功、失败、进行中数量和耗时。备份中已跳过和待核实的设备分别计数。成功时 stdout 打印一次采集目录；部分失败时显示逐设备报告路径。`--details` 展开逐设备结果。
`collect --details` 的交互终端面板还会列出登录、采集及落盘阶段、并发和耗时最长的设备；重定向时显示逐设备进度。
`--quiet` 隐藏进度，结果及报告路径仍写 stdout。`--format json` 与 `--json` 选择相同的结果格式。自动化可用 `netops --json --quiet collect`，这两个选项也支持写在子命令之后。
JSON 的 schema 由命令路径和版本组成，例如 `netops.collect.v1`。批次 report.json 与终端 JSON 使用相同模型。
每个目标都有状态、稳定 failure.Code 与原因；没有把设备回显作为错误文本。
部分结果、退出失败、取消与文件持久化状态会保留。输出失败使批次不完整。

CLI 备份调用 ops.Backup，同时保存本批 Session.Config 原文；netops 的规范化去重不会
让本批导出误读旧原文。配置备份文件名为 `hostname-IP.txt`，清单记录观测时间、字节数与 SHA-256。
export/diff 只读明确批次并校验摘要；不自动选择“最新批次”。Cisco/Comware 文本差异
调用 ops.Compare 并遮蔽密码；其余格式只报告内容摘要变化，二进制不强行解码。

成功策略：selected 允许明确筛选与抽样跳过；strict 要求清单条目全部成功；verified
仅适用于 TFTP，要求独立服务端证明和本地持久化。空执行批次不是成功。
退出码采用 netops term：0 成功，1 失败/部分完成，2 参数/配置问题，3 显式 `backup diff --fail-on changed` 命中，130 中断。

## TFTP 归档与迁移

`backup plan --method tftp` 先检查目标平台与参数，`backup tftp` 再预检
归档端并执行设备上传。`tftp.server` 是设备使用的上传主机。
`tftp.verification_root` 可填写本地绝对路径或 `ssh://user@host/absolute/path`。
SSH 目标使用配套的 v3 worker，路径由 `tftp.worker` 设置。
`bin/tftp-archive --version` 显示协议版本。升级前先结束旧批次，为 v3
指定独占接收目录，并按服务器架构安装配套二进制。

核验模式记录设备回执、服务端摘要、本地持久化和收尾结果。服务端已归档
的文件在收尾后保留。固定文件名失败时会隔离该文件。确认所有在途上传
已结束后，可在归档端用 `tftp-archive --root <目录> --recover <文件名>`
解除隔离。远程 SCP/FTP 导出基于设备回执。

旧 netman 用户可用 `config defaults` 查看新配置结构，将原有设备与归档
设置映射到 `ssh`、`netdisco` 和 `tftp`，按上文重命名凭据环境变量后
运行 `config check`。自动化应迁移到 `netops/v1` 报告结构。

拓扑描述的读写能力由 NetOps SDK 的设备平台配置决定。H3C、Cisco 和 Hillstone 有描述
变更支持，Huawei、Junos 可读取，PAN-OS 仅发现邻居。无相应能力的目标
显示 `unsupported`。实际平台能力以命令预览和逐台报告为准。
