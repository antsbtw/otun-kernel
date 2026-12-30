package realm

// first_response.go —— 「第一次拿到隧道响应之前,内核建了几次住宅连接」(service-quality #60)。
//
// ★ 为什么要它:App 的首探(N1 first_roundtrip_ms)从本地 TUN 就绪开始计时,包含整次住宅建连。
// hy2 首探里只建 1 次连接;TCP 系(reality / trojan / vmess / ss)每条连接各建一次,首探
// (DNS + HTTPS)至少 2 次,摘要只能给出其中一条,拆不开。这里按出站统计一个窗口:
// 从这个出站第一次住宅建连开始,到经它的某条连接第一次读到响应字节为止,共建了几次、
// 失败几次、合计耗时多少,窗口结束时发一条 first_response 事件(和 conn_quality 同一出口)。
//
// ★ 窗口:每个出站一个;换网(InterfaceUpdated)和 App 复位(hy2 ResetRealm)后重开。
// 建连只计已输出摘要的那些(App 注册了摘要 sink 时),和摘要口径一致。
// 经这个出站的任何连接都算(包括 urltest 测速):事件回答的是「隧道第一次有响应之前」。
//
// 🔴 隐私:只有出站 tag、realm_id、协议名、计数和毫秒数。

import (
	"sync"
	"time"

	"github.com/sagernet/sing/common/logger"
)

// EventKindFirstResponse 是 first_response 事件的 kind。
const EventKindFirstResponse = "first_response"

// FirstResponseEvent:一个出站第一次读到隧道响应时发一条。
type FirstResponseEvent struct {
	Kind          string `json:"kind"`
	At            int64  `json:"at"` // UTC 毫秒,读到第一个响应字节的时刻
	Outbound      string `json:"outbound,omitempty"`
	RealmID       string `json:"realm_id,omitempty"`
	InnerProtocol string `json:"inner_protocol"`
	// RealmDials:窗口内输出了摘要的住宅建连次数(含失败)。hy2 正常是 1。
	RealmDials int `json:"realm_dials_before_first_response"`
	// RealmDialsFailed:其中失败的次数(final_fail_stage 非空)。
	RealmDialsFailed int `json:"realm_dials_failed_before_first_response"`
	// RealmDialMs:这些建连各自耗时之和。并发建连时会大于墙钟时间。
	RealmDialMs int64 `json:"realm_dial_ms_before_first_response"`
	// FirstResponseMs:窗口内第一次建连开始 → 读到第一个响应字节(墙钟)。
	FirstResponseMs int64 `json:"first_response_ms"`
}

type firstResponseWindow struct {
	start    time.Time
	realmID  string
	protocol string
	dials    int
	failed   int
	dialMs   int64
	done     bool
}

var firstResponses struct {
	access     sync.Mutex
	byOutbound map[string]*firstResponseWindow
}

// recordDialForFirstResponse 由 Emit 调用:把一次建连计进它所属出站的窗口。
func recordDialForFirstResponse(trace *Trace) {
	outbound, realmID, protocol, start, totalMs, failed := trace.firstResponseInfo()
	if outbound == "" {
		return
	}
	firstResponses.access.Lock()
	defer firstResponses.access.Unlock()
	if firstResponses.byOutbound == nil {
		firstResponses.byOutbound = make(map[string]*firstResponseWindow)
	}
	window := firstResponses.byOutbound[outbound]
	if window == nil {
		window = &firstResponseWindow{start: start, realmID: realmID, protocol: protocol}
		firstResponses.byOutbound[outbound] = window
	}
	if window.done {
		return
	}
	window.dials++
	window.dialMs += totalMs
	if failed {
		window.failed++
	}
}

// FirstResponsePending 报告这个出站的窗口还开着(还没读到过响应)。出站据此决定要不要给
// 新连接包一层「读到第一个字节就上报」;窗口关了之后不再包,生产路径不多做事。
func FirstResponsePending(outbound string) bool {
	if outbound == "" || !EventsEnabled() {
		return false
	}
	firstResponses.access.Lock()
	defer firstResponses.access.Unlock()
	window := firstResponses.byOutbound[outbound]
	return window == nil || !window.done
}

// FirstResponseSeen:经这个出站的某条连接读到了第一个响应字节。窗口开着且建过连接时
// 发一条 first_response 事件并关窗;其余情况什么都不做。
func FirstResponseSeen(log logger.Logger, outbound string) {
	firstResponses.access.Lock()
	window := firstResponses.byOutbound[outbound]
	if window == nil || window.done || window.dials == 0 {
		firstResponses.access.Unlock()
		return
	}
	window.done = true
	now := time.Now()
	event := FirstResponseEvent{
		Kind:             EventKindFirstResponse,
		At:               now.UnixMilli(),
		Outbound:         outbound,
		RealmID:          window.realmID,
		InnerProtocol:    window.protocol,
		RealmDials:       window.dials,
		RealmDialsFailed: window.failed,
		RealmDialMs:      window.dialMs,
		FirstResponseMs:  now.Sub(window.start).Milliseconds(),
	}
	firstResponses.access.Unlock()
	EmitEvent(log, event)
}

// ResetFirstResponse 重开这个出站的窗口(换网、App 复位之后)。
func ResetFirstResponse(outbound string) {
	firstResponses.access.Lock()
	defer firstResponses.access.Unlock()
	delete(firstResponses.byOutbound, outbound)
}

// FirstResponseHook 挂在出站返回的连接上:第一次读到数据时调一次 FirstResponseSeen。
// 零值不可用,用 NewFirstResponseHook;窗口已关时返回 nil,调用方不必包装。
type FirstResponseHook struct {
	once     sync.Once
	log      logger.Logger
	outbound string
}

// NewFirstResponseHook 在窗口开着时返回一个钩子,否则返回 nil。
func NewFirstResponseHook(log logger.Logger, outbound string) *FirstResponseHook {
	if !FirstResponsePending(outbound) {
		return nil
	}
	return &FirstResponseHook{log: log, outbound: outbound}
}

// Read 在 n > 0 时触发一次。nil 钩子安全。
func (h *FirstResponseHook) Read(n int) {
	if h == nil || n <= 0 {
		return
	}
	h.once.Do(func() { FirstResponseSeen(h.log, h.outbound) })
}
