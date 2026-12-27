# Changelog

## [Unreleased]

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
