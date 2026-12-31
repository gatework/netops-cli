package suite

import "github.com/gatework/netops/v2/patrol"

// Case guidance contains no inventory, domain grants or implicit network action.
func reviewCases() []patrol.ReviewCase {
	return []patrol.ReviewCase{
		{Name: "endpoint", Sources: []string{"wireless", "swtele", "fabric", "firemon"}, Steps: []string{"按终端、时间和网络范围核对接入位置、链路及访问判定。", "同址或同时发生不足以证明同因。核对受影响终端的端到端访问结果。"}},
		{Name: "dns", Sources: []string{"bam", "firemon"}, Steps: []string{"核对每个视图的保存和部署回执，分开记录客户端回答与设备缓存。", "按业务时段核对实际访问目标及返回结果。"}},
		{Name: "monitor", Sources: []string{"baseline", "swtele"}, Steps: []string{"核对整改对象和运行状态，按同设备、同接口、同时间范围比对已有监测记录。", "确认监控接收端已取得整改后的有效观测。"}},
	}
}
