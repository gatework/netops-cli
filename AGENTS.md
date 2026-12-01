# netops-cli 开发说明

遵循 [gatework Go 工程规范（go-standards/STANDARD.md）](https://github.com/gatework/go-standards/blob/v1.2.0/STANDARD.md)，使用 `make check` 验证。

CLI 负责命令、配置与批次流程。设备交互通过 net-connector 的公开接口，通用能力复用 netops。归档 worker 独立于设备会话。
