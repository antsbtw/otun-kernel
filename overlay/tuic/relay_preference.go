package tuic

// relay_preference.go —— TUIC 住宅面「直连连败改走中继」(issue #12 Q1,用户 12-06 批准进本批)。
//
// ★ 背景:hy2 早有这套逻辑(third_party/sing-quic/hysteria2/realm_relay_fallback.go,
// 10-20 现场:中间设备在每条新 UDP 流开始约 0.2s 后掐断,打洞包都通、QUIC 握手超时)。
// TUIC 住宅面原先在「打洞成功、握手失败」时**完全不回退中继**:transport/realm 的打洞
// 只在打洞本身失败时走中继,握手由 TUIC 引擎在拿到 socket 之后自己做,失败后下一个请求
// 重新打洞、照样超时,一直如此。
//
// ★ 策略(与 hy2 同参数):
//   - 直连打洞成功后 QUIC 握手**超时**,记一次失败;连续 relayPreferThreshold 次后,之后
//     一段时间的建连跳过打洞直接走中继,时长 relayPreferBackoff 起翻倍、封顶 relayPreferMaxBackoff。
//   - 直连握手成功清零。中继握手成功不清零(否则偏好期一过又要先在直连上白等一次)。
//   - 偏好期内中继失败(会合面没给中继地址、中继连不上)时照常打洞,不卡死在偏好期里。
//   - 只认超时:证书错误等握手失败与路径无关,换中继也一样失败,不计数。
//   - 建连被取消(出站关闭、App 复位)时 TUIC 引擎不回调,不计数。
//
// 🔴 与 hy2 的差别:hy2 直连握手成功后还要等「直连验证」(收到对端 ACK)才清零;TUIC 没有
// 这一层,握手成功即清零。「握手能过、数据面不通」的情况这里覆盖不到,由空闲超时兜底。
//
// 计数只在进程内。App 判定掉线后应先调复位入口(adapter.RealmResetter),不要重启服务,
// 否则计数清零(issue #12 方案 A)。

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common/logger"
)

const (
	relayPreferThreshold  = 2
	relayPreferBackoff    = time.Minute
	relayPreferMaxBackoff = 10 * time.Minute
)

type relayPreference struct {
	access   sync.Mutex
	logger   logger.Logger
	now      func() time.Time
	failures int
	backoff  time.Duration
	until    time.Time
	// lastDirect:最近一次建连拿到的是直连打洞(而不是中继)。只有直连的握手结果才计数。
	lastDirect bool
}

func newRelayPreference(log logger.Logger) *relayPreference {
	return &relayPreference{logger: log, now: time.Now}
}

// preferRelay 报告本次建连是否应跳过打洞直接走中继。
func (p *relayPreference) preferRelay() bool {
	p.access.Lock()
	defer p.access.Unlock()
	return p.now().Before(p.until)
}

// punched 记下这次建连走的是直连还是中继。
func (p *relayPreference) punched(viaRelay bool) {
	p.access.Lock()
	p.lastDirect = !viaRelay
	p.access.Unlock()
}

// handshakeDone 接 TUIC 引擎的握手结果(tuic.ClientOptions.HandshakeDone)。
func (p *relayPreference) handshakeDone(err error) {
	p.access.Lock()
	defer p.access.Unlock()
	if !p.lastDirect {
		return
	}
	if err == nil {
		if p.backoff != 0 && p.logger != nil {
			p.logger.Info("realm tuic: direct handshake succeeded, relay preference cleared")
		}
		p.failures = 0
		p.backoff = 0
		p.until = time.Time{}
		return
	}
	if !isHandshakeTimeout(err) {
		return
	}
	p.failures++
	if p.failures >= relayPreferThreshold {
		if p.backoff == 0 {
			p.backoff = relayPreferBackoff
		} else {
			p.backoff = min(p.backoff*2, relayPreferMaxBackoff)
		}
		p.until = p.now().Add(p.backoff)
	}
	if p.logger != nil {
		p.logger.Warn("realm tuic: handshake timed out after punch (", p.failures, " consecutive), relay preferred for ", p.backoff, ": ", err)
	}
}

func isHandshakeTimeout(err error) bool {
	var idleErr *quic.IdleTimeoutError
	var handshakeErr *quic.HandshakeTimeoutError
	if errors.As(err, &idleErr) || errors.As(err, &handshakeErr) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
