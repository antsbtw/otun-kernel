package realm

// probe_errcode.go —— 把错误原文映射为稳定枚举，便于聚合。
// 原文仍完整保留在 error_msg，枚举只是聚合键。
//
// ★ 搬自旧探针内核 probe 分支（commit 1d606d93），并在 kernel 侧修了一个
// 🔴 实测暴露的归类 bug，见 classifyError 上方注释。

import (
	"errors"
	"strings"

	"github.com/sagernet/sing-quic/hysteria2"
	squic "github.com/sagernet/sing-quic/hysteria2/realm"
)

const (
	ErrCodeUnknown        = "unknown"
	ErrCodeTimeout        = "timeout"
	ErrCodeCanceled       = "canceled"
	ErrCodeNoCandidates   = "no_candidates"
	ErrCodeNoSTUNResponse = "no_stun_response"
	// ErrCodeUnconfirmed:收到了节点的打洞包、也回了应答,但 1.5 秒内没收到节点的应答
	// (节点到我通、我到节点不通)。节点侧对应 "punch respond timeout"。原先落到 unknown(issue #12 Q2)。
	// 只出现在 fail_stage=punch;码里不带 punch 前缀,App 拼会话失败码时加阶段前缀成 punch_unconfirmed
	// (总指挥 12-06 定,原名 punch_unconfirmed 会被拼成 punch_punch_unconfirmed)。
	ErrCodeUnconfirmed       = "unconfirmed"
	ErrCodeDNSFailure        = "dns_failure"
	ErrCodeConnectionRefused = "connection_refused"
	ErrCodeNetworkUnreach    = "network_unreachable"
	ErrCodeTLSFailure        = "tls_failure"
	ErrCodeAuthFailure       = "auth_failure"
	ErrCodeHTTPStatus        = "http_status"
	// ErrCodeNotAssigned：节点不认识这个用户（鉴权返 404）。
	//
	// 这**不是节点故障**，而是该账号没被分配到这个节点
	// （residential 是按需分配主/备，不是全节点可用）。
	// 与 auth_failure（凭证错/被拒）必须分开：前者说明"没分配"，
	// 后者说明"分配了但凭证不对"，指向完全不同的处理。
	// 混在一起会让未分配的健康节点在面板上显示成不可达。
	ErrCodeNotAssigned = "not_assigned"

	// 会合面 /connect 的结构化失败（施工单 K6，定稿 §3.4）。与节点侧失败分开：
	//   rendezvous_auth_rejected：会合面 401/403（凭证无效 / 账号停用）—— 走账号流程；
	//   rendezvous_not_found    ：会合面 404 realm_not_found（节点没注册）—— 节点故障，交主备切换；
	//   rendezvous_rate_limited ：会合面 503（限流）。
	// 改前分别是 auth_failure / not_assigned / http_status。
	ErrCodeRendezvousAuthRejected = "rendezvous_auth_rejected"
	ErrCodeRendezvousNotFound     = "rendezvous_not_found"
	ErrCodeRendezvousRateLimited  = "rendezvous_rate_limited"
)

// classifyError 按最具体优先匹配。顺序有意义：先匹配具体成因，
// 再落到 timeout 这类宽泛特征，避免「DNS 超时」被粗分成 timeout。
//
// 🔴 实测修正（2026-07-30，本轮 T5 暴露）：原版只按字符串认 hy2 的 404 措辞
// "authentication failed, status code: 404"，而五协议走的是会合面控制客户端，
// 同一个「节点没分配」错误的原文是 "control 404/realm_not_found: realm not registered"
// —— 不含 "status code: 404"，会被归成 unknown。
//
// ★ 后果正是本轮要防的「两把尺子」：同一种失败，hy2 报 not_assigned、
// 五协议报 unknown，面板上看着是两类问题，实际是一类。
// 修法是**优先按类型判**（*squic.StatusError 带真实 StatusCode），
// 字符串匹配退化为兜底 —— 类型比措辞稳定，措辞会随上游改。
func classifyError(err error) string {
	if err == nil {
		return ""
	}
	// 类型优先：会合面返回的 HTTP 状态码是结构化的，不必猜措辞。
	var statusErr *squic.StatusError
	if errors.As(err, &statusErr) {
		switch {
		case statusErr.StatusCode == 404:
			return ErrCodeRendezvousNotFound
		case statusErr.StatusCode == 401, statusErr.StatusCode == 403:
			return ErrCodeRendezvousAuthRejected
		case statusErr.StatusCode == 503:
			return ErrCodeRendezvousRateLimited
		case statusErr.StatusCode > 0:
			return ErrCodeHTTPStatus
		}
	}
	// hy2 节点认证失败（数据面握手回非 200）：404 = 该账号没分配到这个节点。
	var authErr *hysteria2.AuthError
	if errors.As(err, &authErr) {
		if authErr.StatusCode == 404 {
			return ErrCodeNotAssigned
		}
		return ErrCodeAuthFailure
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "no compatible peer addresses"):
		return ErrCodeNoCandidates
	case strings.Contains(msg, "punch unconfirmed"):
		return ErrCodeUnconfirmed
	case strings.Contains(msg, "no stun responses"):
		return ErrCodeNoSTUNResponse
	// STUN 服务器域名一个都没解析出来:原文 "no STUN servers resolved",不含 "dns" 字样,
	// 此前落到 unknown(Apple 端 stun_unknown 的来源之一,内核 12-06 回复)。
	case strings.Contains(msg, "no stun servers resolved"), strings.Contains(msg, "resolve stun server"):
		return ErrCodeDNSFailure
	case strings.Contains(msg, "no such host"), strings.Contains(msg, "dns"):
		return ErrCodeDNSFailure
	case strings.Contains(msg, "connection refused"):
		return ErrCodeConnectionRefused
	// 本机防火墙、安全软件拦截出站:Windows 原文 "An attempt was made to access a socket in a way
	// forbidden by its access permissions"(WSAEACCES),含 forbidden,原先被下面的通用 auth 匹配
	// 归成 auth_failure,会合面阶段拼成 rendezvous_auth_failure,后端读成账号问题(issue #12,12-06)。
	// macOS/Linux 的 EACCES/EPERM 同理。与「对端拒绝」一样是连不上,归 connection_refused,不新增取值。
	case strings.Contains(msg, "forbidden by its access permissions"),
		strings.Contains(msg, "permission denied"),
		strings.Contains(msg, "operation not permitted"):
		return ErrCodeConnectionRefused
	case strings.Contains(msg, "network is unreachable"), strings.Contains(msg, "no route to host"):
		return ErrCodeNetworkUnreach
	case strings.Contains(msg, "x509"), strings.Contains(msg, "tls"), strings.Contains(msg, "certificate"):
		return ErrCodeTLSFailure
	// 404 必须先于通用 auth 匹配 —— 原文是
	// "authentication failed, status code: 404"，同时含 "auth" 与 "404"。
	// 顺序反了就会被归成 auth_failure，"没分配"和"凭证错"混为一谈。
	//
	// 🔴 三种措辞都要认，因为两条路径的 404 说法不同（见函数头注释）：
	//   hy2  ：authentication failed, status code: 404
	//   五协议：control 404/realm_not_found: realm not registered
	// 类型判断（上面的 StatusError）是主路径，这里是错误被扁平化后的兜底。
	//
	// 会合面的扁平化措辞（control <code>/...）先于节点措辞判，与上面的类型判断同一归类。
	case strings.Contains(msg, "control 404/"), strings.Contains(msg, "realm_not_found"):
		return ErrCodeRendezvousNotFound
	case strings.Contains(msg, "control 401/"), strings.Contains(msg, "control 403/"):
		return ErrCodeRendezvousAuthRejected
	case strings.Contains(msg, "control 503/"):
		return ErrCodeRendezvousRateLimited
	case strings.Contains(msg, "status code: 404"), strings.Contains(msg, "status code 404"):
		return ErrCodeNotAssigned
	case strings.Contains(msg, "unauthorized"), strings.Contains(msg, "forbidden"), strings.Contains(msg, "auth"):
		return ErrCodeAuthFailure
	case strings.Contains(msg, "unexpected status"), strings.Contains(msg, "status code"):
		return ErrCodeHTTPStatus
	case strings.Contains(msg, "context canceled"):
		return ErrCodeCanceled
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline exceeded"):
		return ErrCodeTimeout
	default:
		return ErrCodeUnknown
	}
}
