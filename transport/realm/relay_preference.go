package realm

// relay_preference.go —— TCP 系协议(Reality / Trojan / SS / VMess)住宅面「打洞连败改走中继」
// (service-quality #15 第 1 条,2026-12-09)。
//
// ★ 背景:这四个协议每条代理连接都单独打洞。对称 NAT(如江西联通)下打洞必败,每条连接都
// 白做一遍 STUN + 打洞(与中继竞速或等满打洞超时)才落到中继上。
//
// ★ 策略(参数与 overlay/tuic/relay_preference.go 同,阈值按 #15 定为 3):
//   - 计一次失败:正常模式下这次建连最终走了中继(打洞没打赢);或打洞成功但随后的握手超时。
//   - 连续 relayPreferThreshold 次后,relayPreferBackoff 内的建连跳过打洞直接走中继
//     (ModeRelayOnly,不做 STUN);再到期后先试打洞,仍失败则偏好期翻倍,封顶 relayPreferMaxBackoff。
//   - 打洞直连且握手成功:清零。偏好期内走中继的建连不计数。
//   - 网络变化(出站 InterfaceUpdated)时清零,换网后重新试打洞。
//   - 偏好期内中继失败在打洞 / 中继阶段(会合面没给中继、中继连不上)时照常打洞;
//     失败在会合面(限流、鉴权)时不再打洞,免得多发一次 /connect。
//   - 只认超时:证书错误等握手失败与路径无关,不计数。建连被取消不计数。
//
// 🔴 只在生产路径生效:mode 为 ModeNormal 且没有注入 trace(探针)时。
// 计数只在进程内,每个出站一份。

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing/common/logger"
)

const (
	relayPreferThreshold  = 3
	relayPreferBackoff    = time.Minute
	relayPreferMaxBackoff = 10 * time.Minute
)

// RelayPreference 是一个出站的打洞连败计数。nil 可用:等于不启用。
type RelayPreference struct {
	access   sync.Mutex
	logger   logger.Logger
	label    string
	now      func() time.Time
	failures int
	backoff  time.Duration
	until    time.Time
}

// NewRelayPreference 创建计数器。label 只用于日志(一般是出站 tag)。
func NewRelayPreference(log logger.Logger, label string) *RelayPreference {
	return &RelayPreference{logger: log, label: label, now: time.Now}
}

// Reset 清零(网络变化时调)。
func (p *RelayPreference) Reset() {
	if p == nil {
		return
	}
	p.access.Lock()
	defer p.access.Unlock()
	p.failures = 0
	p.backoff = 0
	p.until = time.Time{}
}

func (p *RelayPreference) preferRelay() bool {
	p.access.Lock()
	defer p.access.Unlock()
	return p.now().Before(p.until)
}

// record 记一次正常模式建连的结果。viaRelay:打洞没打赢、落到了中继上。
func (p *RelayPreference) record(viaRelay bool, handshakeErr error) {
	p.access.Lock()
	defer p.access.Unlock()
	now := p.now()
	if !viaRelay {
		if handshakeErr == nil {
			if p.backoff != 0 && p.logger != nil {
				p.logger.Info("realm ", p.label, ": punched and handshake succeeded, relay preference cleared")
			}
			p.failures = 0
			p.backoff = 0
			p.until = time.Time{}
			return
		}
		if !isTimeout(handshakeErr) {
			return
		}
	}
	p.failures++
	// 并发建连会一起报失败:偏好期还没到期时不再叠加,只在到期后的那次失败翻倍。
	if p.failures < relayPreferThreshold || now.Before(p.until) {
		return
	}
	if p.backoff == 0 {
		p.backoff = relayPreferBackoff
	} else {
		p.backoff = min(p.backoff*2, relayPreferMaxBackoff)
	}
	p.until = now.Add(p.backoff)
	if p.logger != nil {
		p.logger.Warn("realm ", p.label, ": punch failed ", p.failures, " times in a row, going straight to relay for ", p.backoff)
	}
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// PunchPreferring 是 TCP 系 overlay 的打洞入口:按 pref 决定先走中继还是照常打洞。
//
// 返回:
//   - punched:打出来的连接;
//   - trace:交给 overlay 后续 FailAndEmit / HandshakeDoneAndEmit 的埋点(可能为 nil,
//     与 SessionOr 的语义一致);
//   - handshakeDone:overlay 握手结束后必须调一次(成功传 nil),用来记直连握手结果。
//
// 失败时本函数已输出埋点,overlay 直接返回错误即可。
// pref 为 nil、mode 不是 ModeNormal 或注入了 trace(探针)时,行为与原
// SessionOr + PunchTracedWithMode 完全一样。
func PunchPreferring(
	ctx context.Context,
	cfg Config,
	realmID string,
	protocol string,
	injected *Trace,
	mode PunchMode,
	pref *RelayPreference,
) (punched *PunchedConn, trace *Trace, handshakeDone func(error), err error) {
	noop := func(error) {}
	if pref == nil || mode != ModeNormal || injected != nil {
		trace = SessionOr(injected, realmID, protocol)
		punched, err = PunchTracedWithMode(ctx, cfg, realmID, trace, mode)
		if err != nil {
			Emit(cfg.Logger, trace)
			return nil, nil, nil, err
		}
		return punched, trace, noop, nil
	}

	if pref.preferRelay() {
		emitted, local := sessionWithLocal(realmID, protocol)
		local.SetPunchSkipped(PunchSkippedRelayPreferred)
		local.SetRelayFallback(RelayFallbackPreferRelay)
		punched, err = PunchTracedWithMode(ctx, cfg, realmID, local, ModeRelayOnly)
		if err == nil {
			return punched, emitted, noop, nil
		}
		Emit(cfg.Logger, emitted)
		if ctx.Err() != nil || local.FailStage == FailStageRendezvous {
			return nil, nil, nil, err
		}
		if cfg.Logger != nil {
			cfg.Logger.Warn("realm ", protocol, ": relay preferred but failed, punching anyway: ", err)
		}
	}

	emitted, local := sessionWithLocal(realmID, protocol)
	punched, err = PunchTracedWithMode(ctx, cfg, realmID, local, mode)
	if err != nil {
		Emit(cfg.Logger, emitted)
		return nil, nil, nil, err
	}
	if path, _ := local.PathInfo(); path == PathRelay {
		pref.record(true, nil)
		return punched, emitted, noop, nil
	}
	return punched, emitted, func(handshakeErr error) {
		if errors.Is(ctx.Err(), context.Canceled) {
			return
		}
		pref.record(false, handshakeErr)
	}, nil
}

// sessionWithLocal 返回要输出的埋点(没开埋点时为 nil)和一个一定非 nil 的本地埋点:
// 开了埋点时两者是同一个;没开时本地埋点只用来看这次走了哪条路,不输出。
func sessionWithLocal(realmID, protocol string) (emitted *Trace, local *Trace) {
	emitted = Session(realmID, protocol)
	if emitted != nil {
		return emitted, emitted
	}
	return nil, NewTrace(realmID, protocol)
}
