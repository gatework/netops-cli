package netops

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	bam "github.com/gatework/bam-cli/operator"
	firemon "github.com/gatework/firemon/operator"
	"github.com/gatework/netops/v2/bootstrap"
)

// Templates use the same builtins as the running policy.
func starterRoot(name string) string {
	b, _ := (*bootstrap.Environment)(nil).ResolveCollection("netops", 0)
	return fmt.Sprintf(`# Gatework · https://github.com/gatework
# 先编辑 environments/<环境>/config/inventory.yml，再核对可信主机和设备凭据。
# 可选 Shell 覆盖项，按需在自己的终端执行，通常无需设置。
# export GATEWORK_HOME="$HOME/.gatework"
# export GATEWORK_ENVIRONMENT="%[2]s"
# export GATEWORK_LOG_LEVEL=info
layout_version: %[1]d
default_environment: %q
# 共享默认值。设备上限及模块例外在 environment.yml 中设定。
collect:
  parallel: %d
  device_timeout: %s
ssh:
  login_timeout: %s
  command_timeout: %s
# 只影响已授权采集可复用的时间。终端与快速指标、其他运行态、运行配置。
freshness:
  fast: %s
  runtime: %s
  running_config: %s
# offline 保持普通查询离线。auto 仅在显式授权的采集中复用有效证据。
refresh:
  mode: %s
  retry_after: %s
# 定时采集独立开关。先配好模块范围，用 netops schedule plan 核对。
# 需显式启动 netops schedule run。周期设为 0s 可关闭对应类别。
schedule:
  enabled: false
  fast: %s
  runtime: %s
  running_config: %s
  timeout: %s
  # offset: 0s  # 相对各模块 UTC 错峰时间的额外偏移
logging:
  # level: info  # debug、info、warn、error、off
  file:
    enabled: false
    max_size_mb: 50
    max_age_days: 14
    max_backups: 10
`, bootstrap.LayoutVersion, name, b.Parallel, b.DeviceTimeout, b.LoginTimeout, b.CommandTimeout, b.FastTTL, b.RuntimeTTL, b.ConfigTTL, b.RefreshMode, b.RetryAfter, b.FastTTL, b.RuntimeTTL, b.ConfigTTL, bootstrap.DefaultScheduleTimeout)
}

func starterProfile() string {
	return fmt.Sprintf(`# 文件路径相对本目录。清单只填设备信息，口令单独存放。
inventory: inventory.yml
# env_file: ../secrets/devices.env
# execution_owner: cli  # 仅在确认执行权归属后填写 cli 或 motor

# 环境层未填写的字段继承 gatework.yml。max_parallel 始终限制本环境并发。
collect:
  max_parallel: %d
  # parallel: 50
  # device_timeout: 5m
  # 调度周期逐项继承项目值。Fabric、Wireless、Swtele 默认三类均有周期。
  # 只需一类时，将其余类别显式设为 0s，例如仅采运行态时设 fast: 0s 和 running_config: 0s。
  modules:
    fabric:
      parallel: 20
      # schedule: {enabled: true, select: [site=lab], runtime: 2h}
    wireless:
      parallel: 10
      # schedule: {enabled: true, select: [site=lab], fast: 30m}
    # swtele:
    #   parallel: 20
    #   device_timeout: 5m
    #   schedule:
    #     enabled: true
    #     select: [site=lab]  # 也可改为 all: true，二者只能选一
    #     fast: 30m
    #     runtime: 2h
    #     running_config: 48h
    #     timeout: 20m
    #     offset: 0s
    # 以下三项仅提供配置定时采集。多个模块选中同一设备可能重复登录。
    # netops:
    #   schedule: {enabled: true, select: [site=lab], running_config: 48h}
    # baseline:
    #   schedule: {enabled: true, select: [site=lab], running_config: 48h}
    # firemon:
    #   schedule: {enabled: true, select: [site=lab], running_config: 48h}

# freshness: {fast: 30m, runtime: 2h, running_config: 48h}
# refresh: {mode: offline, retry_after: 2m}

# 含当前版本，相邻重复内容合并。受保护批次额外保留。
# 仅设置保留策略不会删除历史。先核验备份和引用，再单独启用 netops history maintain。
history:
  config_versions: %d
  full_days: %d
  daily_days: %d
ssh:
  host_key_policy: strict
  port: 22
  # known_hosts: known_hosts  # 先核对设备主机密钥
  # login_timeout: 15s
  # command_timeout: 30s
  # connect_retries: 1
  # jump_host: ""
  # legacy: false
`, bootstrap.DefaultParallel, bootstrap.DefaultConfigVersions, bootstrap.DefaultFullDays, bootstrap.DefaultDailyDays)
}

const starterInventory = `# 先删除空列表 []，再取消示例行的注释并替换为真实设备。
devices: []
  # - id: leaf-01
  #   name: leaf-01
  #   platform: cisco_nxos
  #   mgmt: 192.0.2.10
  #   site: lab
`

const starterEnv = `# 私有文件，权限 0600。仅填写需要的项，进程同名变量优先。
# 不要将此文件放入版本库、公开配置或传输清单。
# 共享连接器
# NC_DEVICE_USERNAME=
# NC_DEVICE_PASSWORD=
# NetOps 原生采集
# NETOPS_DEVICE_USERNAME=
# NETOPS_DEVICE_PASSWORD=
# 仅供已接入 Netdisco 的调用使用，设置凭据不会更改本地清单来源
# ND_USERNAME=
# ND_PASSWORD=
# ND_API_KEY=
# 可选归档目标
# NETOPS_ARCHIVE_IDENTITY_FILE=
# NETOPS_ARCHIVE_KEY_PASSPHRASE=
# NETOPS_ARCHIVE_PASSWORD=
# NETOPS_REMOTE_PASSWORD=
`

type starterFile struct {
	name, body string
}

// Templates share the registry with --module. An unselected optional module
// is a reference file only and cannot affect settings discovery.
func starterFiles(selected []string) []starterFile {
	files := []starterFile{
		{"config/environment.yml", starterProfile()},
		{"config/inventory.yml", starterInventory},
		{"secrets/devices.env", starterEnv},
	}
	for _, spec := range modules() {
		name := "config/" + spec.Name + ".yml"
		if spec.Name != "netops" && !slices.Contains(selected, spec.Name) {
			name += ".example"
		}
		files = append(files, starterFile{name, moduleTemplate(spec.Name)})
		switch spec.Name {
		case "bam":
			files = append(files, starterFile{"config/bam/patrol.yml", bam.PatrolTemplate})
		case "firemon":
			files = append(files, starterFile{"config/firemon/patrol.yml", firemon.PatrolTemplate})
		}
	}
	return files
}

func moduleTemplate(module string) string {
	const header = "# 采集并发与定时设置见 environment.yml 的 collect.modules。\n"
	switch module {
	case "netops":
		return header + `# 受管环境使用 environment.yml 指定的本地清单。以下兼容设置不会将清单切换为 Netdisco。
netdisco:
  cache_mode: prefer
  cache_ttl: 72h
  db_sslmode: verify-full
  # url: https://netdisco.example.org
  # timeout: 30s
  # max_devices: 1000
tftp:
  worker: /usr/local/bin/tftp-archive
  # server: 192.0.2.20
  # verification_root: /srv/tftp
  # vrf: management
  # source_file: ""
  # source_interface: ""
`
	case "swtele":
		return header + `extra_commands: false
# history_days: 90
# retention_batches: 30
# policy: swtele/policy.yml
# lifecycle: swtele/lifecycle.yml
# oui_file: swtele/oui.txt
# schedule: "@every 2h"  # 仅用于独立 swtele watch
`
	case "wireless":
		return header + `controllers: []
# timezone: UTC
# policy: wireless/policy.yml
# watch:
#   interval: 30m
#   sweep_timeout: 30m
`
	case "baseline":
		return header + `vendors: {}
# policy: baseline/policy.yml
# naming:
#   pattern: ""
#   roles: {}
`
	case "fabric":
		return header + `intent: ""
# baseline: fabric/baseline.yml
# policy: fabric/policy.yml
`
	case "firemon":
		return header + `timezone: ""
# topology: firemon/topology.yml
# log_setting: ""
`
	case "bam":
		return `# 地址管理服务的公开参数。直连时仅在进程环境中提供以下一项，不读取 devices.env。
# BAM_PASSWORD 或 BAM_API_TOKEN 或 BAM_BEARER_TOKEN。不要把凭据写进此文件。
bam:
  url: ""
  # configuration_id: 1
  # username: ""
  # ca_file: bam/ca.pem
# dns:
#   default_view: 1
`
	case "net-mcp":
		return `# 托管服务专用。请使用独立 GATEWORK_HOME，另行准备策略文件与提供方授权。
# 正式文件声明 policy 后，整个项目禁止个人 stdio。初始化不会启动服务。
# 个人 stdio 请使用另一个未部署的根目录，按需配置提供方，不声明 policy。
version: 1
policy: net-mcp/policy.yml
# bindings: net-mcp/bindings.yml
# netdisco: ../secrets/providers/netdisco.yml
# zabbix: ../secrets/providers/zabbix.yml
`
	}
	return "{}\n"
}

// starterPreview is built entirely from public templates and is safe even if
// an existing installation already has real credentials in devices.env.
func starterPreview(name string) map[string]string {
	files := map[string]string{"gatework.yml": starterRoot(name)}
	for _, f := range starterFiles(nil) {
		files["environments/"+name+"/"+f.name] = f.body
	}
	return files
}

func templateText(files map[string]string) string {
	var out strings.Builder
	for _, path := range slices.Sorted(maps.Keys(files)) {
		fmt.Fprintf(&out, "# %s\n%s\n", path, files[path])
	}
	return out.String()
}
