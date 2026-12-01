# netops-cli

网络设备运维命令行工具。命令 `netops` 负责配置、清单、备份、采集、脚本下发
和拓扑流程。`tftp-archive` 提供配套的 TFTP 文件核验与归档服务。设备连接与
厂商命令交互由 `net-connector` 提供，批处理、存储和拓扑能力复用 `netops`。

## 本地构建

设备导出使用主 `net-connector` 的厂商规程。归档 worker 的 SSH 通道由此工具管理。

```sh
make build
./bin/netops collect --select 'site=hq role=access' --exclude 'hostname=LAB-*'
./bin/netops collection status
```

使用并列仓库验证固定候选依赖时运行 `python3 scripts/verify-modules.py`。脚本生成临时 Go 模块代理，再以 `GOWORK=off -mod=readonly` 构建五个命令。各仓库完成 `make build` 后，`python3 scripts/check-collections.py` 会在隔离的主目录中用本地 SSH 检查采集、回放、取消和备份互通。

现有 `~/.gatework/netops.yml` 与 `netops.env` 可以沿用。配置、命令与迁移方式见
[CLI 使用说明](docs/netops-cli.md)。
