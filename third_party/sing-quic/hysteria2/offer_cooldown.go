package hysteria2

import (
	"errors"
	"strconv"
	"time"

	"github.com/sagernet/sing-quic/hysteria2/realm"
)

// 建连失败冷却（REQ 2026-11-17：账号停用后 14 小时重连 27,711 次）。
//
// ★ 现场：节点对停用账号的 hy2 认证回 404。offer() 失败后只清 pending，不留任何
// 记录，TUN 后台流量一个请求接一个，每个都是一次全新的「会合 → 打洞/中继 → 握手 → 404」，
// 频率只受往返时间限制（约 1–2 秒一次）。
//
// ★ 策略：建连失败后进入冷却期，期内 offer() 直接返回上次的错误，不发起新建连。
//   - 认证失败（服务端回了非 200）：2s 起翻倍，封顶 5 分钟。
//   - 其余失败（STUN / 会合 / 打洞 / 握手超时等）：1s 起翻倍，封顶 30 秒。
//     这些失败本身就要耗时数秒以上，短冷却只是防止紧循环，不影响断网恢复。
//   - 建连成功、或 CloseWithError（网络切换 InterfaceUpdated / 出站关闭）时清零：
//     换网后第一个请求立刻重试，不背上一张网的冷却。
//
// 🔴 冷却期返回的是**上次的原错误对象**，不包装、不改措辞 —— Windows 客户端按
// "authentication failed, status code: <code>" 子串识别认证失败（health.rs AUTH_FAIL_MARKER）。
const (
	authFailCooldownMin = 2 * time.Second
	authFailCooldownMax = 5 * time.Minute
	dialFailCooldownMin = time.Second
	dialFailCooldownMax = 30 * time.Second
)

// AuthError 是服务端对认证请求回了非成功状态码。Error() 原文与旧版
// E.New("authentication failed, status code: ", code) 逐字相同。
type AuthError struct {
	StatusCode int
}

func (e *AuthError) Error() string {
	return "authentication failed, status code: " + strconv.Itoa(e.StatusCode)
}

func isAuthError(err error) bool {
	var authErr *AuthError
	return errors.As(err, &authErr)
}

// offerCooldown 由 Client.connAccess 保护。
type offerCooldown struct {
	err     error
	auth    bool
	backoff time.Duration
	until   time.Time
}

// failed 记一次建连失败，返回本次冷却时长。失败类别（认证/其他）变化时从该类起点重新计。
func (s *offerCooldown) failed(now time.Time, err error) time.Duration {
	auth := isAuthError(err)
	minBackoff, maxBackoff := dialFailCooldownMin, dialFailCooldownMax
	if auth {
		minBackoff, maxBackoff = authFailCooldownMin, authFailCooldownMax
	}
	if s.backoff == 0 || s.auth != auth {
		s.backoff = minBackoff
	} else {
		s.backoff = min(s.backoff*2, maxBackoff)
	}
	s.err = err
	s.auth = auth
	s.until = now.Add(s.backoff)
	return s.backoff
}

// active 返回冷却期内应直接返回的错误；不在冷却期返回 nil。
func (s *offerCooldown) active(now time.Time) error {
	if s.err != nil && now.Before(s.until) {
		return s.err
	}
	return nil
}

func (s *offerCooldown) reset() {
	*s = offerCooldown{}
}

// reportNodeAuthRejected：住宅面（realm）hy2 节点认证失败时上报 source=node_auth
// （施工单 K4）。只认 AuthError；会合面 404 realm_not_found 是 StatusError，不在此列。
// 去重（同一张 token + outbound_tag 5 分钟一次）在 realm.ReportNodeAuthRejected 里。
// 🔴 不新增日志行，AuthError.Error() 原文不变 —— Windows 靠它识别。
func (c *Client) reportNodeAuthRejected(err error) {
	if c.realmOptions == nil {
		return
	}
	var authErr *AuthError
	if !errors.As(err, &authErr) {
		return
	}
	realm.ReportNodeAuthRejected(c.realmOptions.Token, c.realmOptions.RealmID, c.realmOptions.OutboundTag, authErr.StatusCode, authErr.Error())
}
