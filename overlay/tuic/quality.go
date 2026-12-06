package tuic

// quality.go —— TUIC 连接的到节点延迟(N4b)翻译成 transport/realm 的 conn_quality 事件
// (服务质量对齐 v0.3,2026-12-06)。住宅面(本 overlay)和标准面(protocol/tuic 直连)共用。

import (
	"time"

	"github.com/sagernet/sing-box/transport/realm"
	"github.com/sagernet/sing-quic/tuic"
	"github.com/sagernet/sing/common/logger"
)

// QualityEvent 把一份 TUIC 延迟报告转成事件。path / pathFamily 由调用方给:
// 标准面固定 direct;住宅面取最近一次打洞摘要里的路径,拿不到时留空。
// TUIC 只给 N4b,N1b、N2、N5 不出字段。
func QualityEvent(report tuic.ConnRTTReport, outbound string, realmID string, path string, pathFamily string) realm.ConnQualityEvent {
	event := realm.ConnQualityEvent{
		Kind:          realm.EventKindConnQuality,
		At:            time.Now().UnixMilli(),
		Outbound:      outbound,
		RealmID:       realmID,
		InnerProtocol: "tuic",
		Path:          path,
		PathFamily:    pathFamily,
		DurationMs:    report.Duration.Milliseconds(),
		RTTSamples:    report.RTTSamples,
		CloseReason:   report.CloseReason,
	}
	if report.RTTSamples > 0 {
		p50 := report.RTTP50.Milliseconds()
		p95 := report.RTTP95.Milliseconds()
		event.NodeRTTP50Ms = &p50
		event.NodeRTTP95Ms = &p95
	}
	return event
}

// QualityOptions 返回接进 tuic.ClientOptions 的两个回调。pathOf 每次报告时取当前路径。
func QualityOptions(log logger.Logger, outbound string, realmID string, pathOf func() (string, string)) (func(tuic.ConnRTTReport), func() bool) {
	report := func(r tuic.ConnRTTReport) {
		path, family := pathOf()
		realm.EmitEvent(log, QualityEvent(r, outbound, realmID, path, family))
	}
	return report, realm.EventsEnabled
}
