package hysteria2

import (
	"net/netip"
	"sync"
	"time"
)

// 住宅面「打洞成功、握手失败」改走中继（CLIENT_REQ_2026-10-20 K2，问题单 I1）。
//
// ★ 现场：10-20 08:00–08:09 中间设备在每条新 UDP 流开始约 0.2s 后将其掐断。
// 打洞包在前 0.2s 双向都通 → 打洞成功 → QUIC 握手超时（15s）。原代码只在
// 打洞失败时才试中继，握手失败直接返回，8 分钟里换端口重试几十次，一次也没走中继。
//
// ★ 策略：
//  1. 打洞成功但握手失败：本次拨号内立刻换新 nonce 重新 /connect、走中继。
//     不复用原 nonce —— 节点在每次 /connect 时都会无条件去中继报到，但只等
//     relayJoinWindow（25s）；打洞 + 15s 握手超时之后可能已经不在了。
//  2. 连续直连握手失败 ≥ relayPreferThreshold 次：之后一段时间内的拨号跳过
//     打洞直接走中继，时长按 relayPreferBackoff 起翻倍、封顶 relayPreferMaxBackoff；
//     到期后的下一次拨号重新试直连，验证通过即清零，失败则下一档。
//  3. 直连握手成功后 directVerifyDeadline 内一个包都没收到，同样计一次失败
//     （见 realm_direct_verify.go）。
//
// 🔴 只有**直连**验证通过才清零。中继握手成功不清零：否则每次中继连接断了重拨
// 都要先在直连上白等 15s 握手超时，正是要消除的那段不通。
//
// ★ 中继上握手也失败(service-quality #16 KR2,2026-12-29):
//  4. 这台中继记一笔,relayAvoidDuration 内的中继尝试先用别的中继(会合面每次下发两台);
//     下发的中继都失败过时才回到全部列表。
//  5. 立刻进入中继偏好期:下一次拨号不再回去打洞(原来要白等打洞 + 15s 握手超时,
//     一个会话在「打洞 → 握手超时 → 中继 → 握手超时」之间循环 3–5 轮)。
//     偏好期内下发的中继全都失败过,才回去打洞,给直连一次机会。
//  6. 打洞成功、握手失败后要回退中继,但下发的中继全都失败过:不再花 15s 去中继上重复失败,
//     直接把错误交给上层(App / urltest 换出口或协议)。
const (
	relayPreferThreshold  = 2
	relayPreferBackoff    = time.Minute
	relayPreferMaxBackoff = 10 * time.Minute
	relayAvoidDuration    = 10 * time.Minute
)

type relayFallbackState struct {
	access   sync.Mutex
	failures int
	backoff  time.Duration
	until    time.Time
	// badRelays:中继上握手失败过的中继 → 到期时间。
	badRelays map[netip.AddrPort]time.Time
}

// relayHandshakeFailed 记一次中继上的握手失败:这台中继先避开,并进入(或延续)中继偏好期。
// 不动 failures:那是直连的连败数,决定偏好期翻倍;中继失败只保证下一次不回去打洞。
func (s *relayFallbackState) relayHandshakeFailed(now time.Time, relay netip.AddrPort) {
	s.access.Lock()
	defer s.access.Unlock()
	if s.badRelays == nil {
		s.badRelays = make(map[netip.AddrPort]time.Time)
	}
	s.badRelays[relay] = now.Add(relayAvoidDuration)
	if s.backoff == 0 {
		s.backoff = relayPreferBackoff
	}
	if until := now.Add(s.backoff); s.until.Before(until) {
		s.until = until
	}
}

// relaySucceeded:经这台中继握手成功,不再避开它。
func (s *relayFallbackState) relaySucceeded(relay netip.AddrPort) {
	s.access.Lock()
	defer s.access.Unlock()
	delete(s.badRelays, relay)
}

// usableRelays 从会合面下发的中继里去掉近期握手失败过的。
// 全都失败过时返回 nil(由调用方决定是照旧全试、改打洞还是直接报错)。
func (s *relayFallbackState) usableRelays(now time.Time, relays []netip.AddrPort) []netip.AddrPort {
	s.access.Lock()
	defer s.access.Unlock()
	usable := make([]netip.AddrPort, 0, len(relays))
	for _, relay := range relays {
		if until, bad := s.badRelays[relay]; bad {
			if now.Before(until) {
				continue
			}
			delete(s.badRelays, relay)
		}
		usable = append(usable, relay)
	}
	if len(usable) == 0 {
		return nil
	}
	return usable
}

// resetRelays:换网后中继的好坏要重新判断。
func (s *relayFallbackState) resetRelays() {
	s.access.Lock()
	defer s.access.Unlock()
	s.badRelays = nil
}

// handshakeFailed 记一次直连失败（握手失败或验证失败），返回当前连续失败次数。
func (s *relayFallbackState) handshakeFailed(now time.Time) int {
	s.access.Lock()
	defer s.access.Unlock()
	s.failures++
	if s.failures >= relayPreferThreshold {
		if s.backoff == 0 {
			s.backoff = relayPreferBackoff
		} else {
			s.backoff = min(s.backoff*2, relayPreferMaxBackoff)
		}
		s.until = now.Add(s.backoff)
	}
	return s.failures
}

// handshakeSucceeded 记一次直连验证通过并清零，返回此前是否处于中继偏好期。
func (s *relayFallbackState) handshakeSucceeded() bool {
	s.access.Lock()
	defer s.access.Unlock()
	wasRelay := s.backoff != 0
	s.failures = 0
	s.backoff = 0
	s.until = time.Time{}
	return wasRelay
}

// preferRelay 报告本次拨号是否应跳过打洞直接走中继，以及当前连续失败次数。
func (s *relayFallbackState) preferRelay(now time.Time) (int, bool) {
	s.access.Lock()
	defer s.access.Unlock()
	return s.failures, now.Before(s.until)
}

func (c *Client) realmWarn(args ...any) {
	if c.logger != nil {
		c.logger.Warn(args...)
	}
}
