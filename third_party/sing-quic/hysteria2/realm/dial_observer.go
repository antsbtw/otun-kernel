package realm

import "net/netip"

// DialObserver 观测一次发起端 realm 建连(hy2 Client.offerNewRealm)的各个阶段。
//
// ★为什么在 sing-quic 里开这个口子(2026-10-15):五协议的打洞编排在 kernel 自己的
// transport/realm.PunchTraced 里,埋点直接内联;hy2 的编排在本包调用方 hy2 Client 内部,
// kernel 插不进去 —— 于是住宅面(hy2)的 punch_nonce / fail_stage 在生产包里**从来都是空的**
// (10-15 中国移动真机遥测全 null,后端 §3.2 第 2 条)。此前的钩子只在探针 fork
// (go.probe.mod)里,发版 Libbox 不带。现在进树内,由 kernel 侧把回调翻译成 Trace。
//
// 约束:只记录事实,不改变任何控制流;回调里不得阻塞。
// 一次建连一个观测器(Options.NewDialObserver 每次 offer 调一次),Finish 恰好调用一次。
type DialObserver interface {
	// STUNDiscovered:各地址族 STUN 反射地址发现完毕(并集)。
	STUNDiscovered(localAddresses []netip.AddrPort)
	// RendezvousDone:会合面换址完毕,metadata 含本次 nonce(双端 join 键)。
	RendezvousDone(peerAddresses []netip.AddrPort, metadata PunchMetadata)
	// PunchAttempted:某地址族开始打洞(family = "v4"/"v6")。
	PunchAttempted(family string, candidates []netip.AddrPort)
	// PunchSucceeded:打洞落定,winner 地址族与结果。
	PunchSucceeded(family string, result PunchResult)
	// RelaySettled:打洞失败后的中继回退结果(err=nil 即经中继救回)。
	RelaySettled(relayAddr string, err error)
	// HandshakeDone:QUIC 握手 + hy2 认证完成(隧道建立,不代表可用)。
	HandshakeDone()
	// Failed:卡在某阶段。stage 取 "rendezvous" / "stun" / "punch" / "handshake"。
	// 同一次建连可能先 Failed("punch") 再 RelaySettled(nil) —— 打洞失败是真实卡点,
	// 中继救回是附加事实,两者都记(与 kernel transport/realm 口径一致)。
	Failed(stage string, err error)
	// Finish:本次建连结束(成功或失败),观测器在此输出。恰好一次。
	Finish()
}

// 建连种类(服务质量对齐 v0.3,摘要字段 attempt_kind)。
const (
	// AttemptInitial:客户端第一次建连(还没有成功过)。
	AttemptInitial = "initial"
	// AttemptRedial:成功过之后再建连(连接断开、僵死、空闲超时、换网之后)。
	AttemptRedial = "redial"
	// AttemptRelayFallback:打洞后握手失败,换新编号重新会合、改走中继。
	AttemptRelayFallback = "relay_fallback"
	// AttemptDirectRetry:走中继期间的后台直连重试。
	AttemptDirectRetry = "direct_retry"
)

// AttemptKindObserver 是 DialObserver 的可选扩展:建连开始时告诉观测器这是哪种建连。
// 可选接口而不是加进 DialObserver,是为了不改既有实现。
type AttemptKindObserver interface {
	AttemptKind(kind string)
}

// NATTypeObserver 是 DialObserver 的可选扩展:STUN 完成后告诉观测器 NAT 类型的推断
// (GuessNATType 的结果;判不了时为空串),只用于统计。
type NATTypeObserver interface {
	NATTypeGuessed(guess string)
}

// 回退中继的原因(service-quality #16 KR3,摘要字段 relay_fallback)。
const (
	// RelayFallbackPunchFailed:打洞失败,同一次建连里改走中继。
	RelayFallbackPunchFailed = "punch_failed"
	// RelayFallbackHandshakeFailed:打洞成功但握手失败,换新 nonce 重新会合、改走中继。
	RelayFallbackHandshakeFailed = "handshake_failed"
	// RelayFallbackPreferRelay:处在中继偏好期,没打洞直接走中继。
	RelayFallbackPreferRelay = "prefer_relay"
)

// RelayFallbackObserver 是 DialObserver 的可选扩展:这次建连要走中继时告诉观测器原因;
// 因为上一次建连握手失败而回退时,prevNonce 是上一次的 nonce(用来接成 nonce 链),否则为 nil。
type RelayFallbackObserver interface {
	RelayFallback(reason string, prevNonce *PunchMetadata)
}
