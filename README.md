# netops-cli

网络设备运维命令行工具。命令 `netops` 负责配置、清单、备份、采集、脚本下发
和拓扑流程。`tftp-archive` 提供配套的 TFTP 文件核验与归档服务。设备连接与
厂商命令交互由 `net-connector` 提供，批处理、存储和拓扑能力复用 `netops`。

## 常用查询

```sh
netops locate 192.0.2.20 --json
netops path 192.0.2.20 198.51.100.8 --select site=hq --json
netops check --select site=hq --json
netops describe wireless.health.collect --json
netops export -o observations.sqlite
```

定位与巡检读取当前环境的本地证据。按采集 ID 复核时加 `--collection ID`，读取下一页时加 `--offset N`。

## 本地构建

设备导出使用主 `net-connector` 的厂商规程。归档 worker 的 SSH 通道由此工具管理。

```sh
make build
./bin/netops collect --select 'site=hq role=access' --exclude 'hostname=LAB-*'
./bin/netops cache status
./bin/netops change --plan --kind deploy --script ntp.txt
```

使用并列仓库验证固定候选依赖时运行 `python3 scripts/verify-modules.py`。脚本按依赖顺序暂存候选模块，以 `GOWORK=off -mod=readonly` 独立构建九个可执行文件。使用 `--connector /path/to/net-connector` 指定连接器候选源码，`--check` 执行各仓库的完整检查，`--output /path/to/new-directory` 保留代理、日志和二进制。开发未发布的预发布版本时，`--tidy` 可按模块依赖顺序刷新候选校验和。各仓库完成 `make build` 后，`python3 scripts/check-collections.py` 会在隔离的主目录中用本地 SSH 检查采集、回放、取消和备份互通。

在 `~/.gatework/netops.yml` 设置 `environment: operator-network` 即可使用该环境的共享清单、配置缓存和运行回显。配置、命令与迁移方式见
[CLI 使用说明](docs/netops-cli.md)。
