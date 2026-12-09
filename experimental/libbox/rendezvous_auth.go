package libbox

// rendezvous_auth.go —— 住宅线鉴权失败上报（施工单 K1，定稿 §3.1）。
//
// ★ 形态照抄 telemetry.go，但**完全独立**：独立的全局出口，不经 realm.SetSummarySink，
// 不受「发送诊断数据」开关影响。用户关掉诊断时 App 注销的是 TelemetrySink，这里照常工作。
//
// 触发：
//   - source="rendezvous"：会合面 /connect 返回 401 / 403（hy2 与五协议同一收口）；
//     同一张 token 在一次 5 分钟冷却期内只报一次。
//   - source="node_auth"：hy2 节点认证失败（AuthError）；同一张 token + outbound_tag 5 分钟一次。
//
// 未注册时内核不构造事件、不做任何序列化（冷却 / 退避照常）。

import (
	"encoding/json"

	squic "github.com/sagernet/sing-quic/hysteria2/realm"
)

// RendezvousAuthSink 由壳侧实现。
//
// eventJSON 是一个 JSON 对象（字段只增不改，App 忽略不认识的字段）：
//
//	{"source","realm_id","outbound_tag","status","error","message","token_fp"}
//
// token_fp = hex(sha256(token))[:8]，小写；token 原文绝不输出。
//
// 🔴 实现必须**立即返回**（入队即走）：回调跑在连接路径上。
type RendezvousAuthSink interface {
	OnAuthRejected(eventJSON string)
}

// SetRendezvousAuthSink 注册上报出口；传 nil 注销。与 SetTelemetrySink 完全独立。
func SetRendezvousAuthSink(sink RendezvousAuthSink) {
	if sink == nil {
		squic.SetAuthRejectHandler(nil)
		return
	}
	squic.SetAuthRejectHandler(func(event squic.AuthRejectEvent) {
		encoded, err := json.Marshal(event)
		if err != nil {
			return
		}
		sink.OnAuthRejected(string(encoded))
	})
}

// ResetRendezvousCooldown 清掉全部会合面 token 冷却、503 退避和上报去重（答复 Q1）。
//
// 用户**手动**发起连接时调用（iOS：扩展 startTunnel 且来源是 App；按需拉起不要调，
// 否则失去防风暴效果）。清掉后同一张 token 再被拒会重新上报。
// 并发安全，box service 启动前后调用都可以。
func ResetRendezvousCooldown() {
	squic.ResetConnectGuard()
}

// RendezvousStats 返回各出站的会合面 /connect 累计计数（Apple 需求单 K4、service-quality #15），
// JSON 数组，每项：
//
//	{"outbound_tag","realm_id","rendezvous_requests","rendezvous_rate_limited"}
//
// rendezvous_requests 是真正发出的 /connect 次数（含 503 后的重试，冷却期内没发出的不算），
// rendezvous_rate_limited 是其中会合面回 503 的次数。从进程启动起只增不减，
// ResetRendezvousCooldown 不清它。App 在会话开始、结束各读一次，相减即本会话的数。
// hy2 与五协议都计。字段只增不改。
func RendezvousStats() string {
	encoded, err := json.Marshal(squic.ConnectStats())
	if err != nil {
		return "[]"
	}
	return string(encoded)
}
