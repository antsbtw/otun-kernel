package realm

// connect_pacer.go —— 五协议 + TUIC 的 /connect 并发上限、排队与 503 退避重试
// (Apple 需求单 REQUEST_2026-12-09_REALM_PER_CONN_RENDEZVOUS K2 / K3;service-quality #15 第 2、3 条)。
//
// ★ 背景:住宅线 TCP 系协议每条代理连接都单独 /connect。会合面每个出口每个 realm
// 同时只受理 16 个进行中的 /connect,一台设备开个网页就能把它占满,自己和同出口的
// 别人一起吃 503。原先 503 后的退避期(connect_guard.go,1s 起翻倍到 30s)里新拨号
// 直接拿旧错误失败,上层重试又是一轮申请。
//
// ★ 改法(只在本包的打洞路径上,hy2 不经过这里,行为不变):
//   - K2:按会合面(server_url + realm_id,与原退避同键)同时最多 connectMaxInFlight 个
//     /connect 在途,其余排队。排队计入本次拨号的超时,拨号取消即退出。名额只在发
//     /connect 的那一段占用,STUN、打洞、中继都不占。
//   - K3:收到 503 后在本次拨号内按 0.5 / 1 / 2 秒退避各重试一次,仍是 503 才失败
//     (错误原文不变,classifyError 仍归 rendezvous_rate_limited)。等待期间同键的其他
//     拨号也先等到这个时刻再发,不去撞正在限流的会合面。剩余超时不够等下一次时立即
//     返回 503,不空等到超时(那样错误会变成 context deadline,丢掉限流这个事实)。
//   - 发出 /connect 用 ConnectWithoutRateLimitGate:不套 connect_guard 的 503 退避期,
//     由这里接管;401/403 冷却与上报照旧。
//
// 🔴 出口不变:排队、重试都在同一个会合面 + realm 上,不换出口。

import (
	"context"
	"net/netip"
	"sync"
	"time"

	squic "github.com/sagernet/sing-quic/hysteria2/realm"
)

const connectMaxInFlight = 4

// connectRetryDelays 是 503 后各次重试前的等待;长度即最多重试次数。
var connectRetryDelays = []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second}

type connectLane struct {
	slots chan struct{}
	// pauseUntil:最近一次 503 后,同键所有拨号最早可以再发的时刻。
	pauseUntil time.Time
}

var connectLanes = struct {
	sync.Mutex
	byKey map[string]*connectLane
}{byKey: make(map[string]*connectLane)}

// nowPacer / sleepPacer 可在单测中替换。
var (
	nowPacer   = time.Now
	sleepPacer = sleepContext
)

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func laneFor(serverURL, realmID string) *connectLane {
	key := serverURL + "\x00" + realmID
	connectLanes.Lock()
	defer connectLanes.Unlock()
	lane := connectLanes.byKey[key]
	if lane == nil {
		lane = &connectLane{slots: make(chan struct{}, connectMaxInFlight)}
		connectLanes.byKey[key] = lane
	}
	return lane
}

func (l *connectLane) pause() time.Time {
	connectLanes.Lock()
	defer connectLanes.Unlock()
	return l.pauseUntil
}

func (l *connectLane) extendPause(until time.Time) {
	connectLanes.Lock()
	defer connectLanes.Unlock()
	if until.After(l.pauseUntil) {
		l.pauseUntil = until
	}
}

// connectSender 是一次真正的 /connect(生产 = ControlClient.ConnectWithoutRateLimitGate)。
type connectSender func(ctx context.Context, realmID string, addresses []netip.AddrPort, metadata squic.PunchMetadata) (*squic.ConnectResponse, error)

// pacedConnect 按 K2 / K3 发 /connect。serverURL 与 realmID 一起决定排哪条队。
// 每发出一次 /connect 都记进 trace(rendezvous_requests / rendezvous_rate_limited)。
func pacedConnect(
	ctx context.Context,
	send connectSender,
	serverURL string,
	realmID string,
	addresses []netip.AddrPort,
	metadata squic.PunchMetadata,
	trace *Trace,
) (*squic.ConnectResponse, error) {
	lane := laneFor(serverURL, realmID)
	for attempt := 0; ; attempt++ {
		if wait := lane.pause().Sub(nowPacer()); wait > 0 {
			if err := sleepPacer(ctx, wait); err != nil {
				return nil, err
			}
		}
		select {
		case lane.slots <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		response, err := send(ctx, realmID, addresses, metadata)
		<-lane.slots

		rateLimited := err != nil && squic.IsRateLimited(err)
		trace.RendezvousRequested(rateLimited)
		if !rateLimited || attempt >= len(connectRetryDelays) {
			return response, err
		}
		delay := connectRetryDelays[attempt]
		retryAt := nowPacer().Add(delay)
		if deadline, ok := ctx.Deadline(); ok && !retryAt.Before(deadline) {
			return response, err
		}
		lane.extendPause(retryAt)
	}
}
