package hysteria2

// conn_quality.go —— 每条 QUIC 连接的质量统计 + 路径切换事件(服务质量对齐 v0.3,2026-12-06)。
//
// ★ 对应共用约定 v0.3 §7 由内核出的几项(otun-service-quality 仓库):
//   - N1b kernel_first_response_ms:连接就绪后 30 秒内,第一条用户流拿到节点响应的时间。
//     节点拨通目标就回 TCP 响应(成功或 remote error 都算),所以它只证明"到了节点"。
//   - N2  user_traffic_30s:就绪后 30 秒内有没有开过用户流(TCP 流或 UDP 会话)。
//     保活、探测不走流;App 的探测、内核自己的测速由 kernel 侧按 FlowClass 排除。
//   - N4b node_rtt_p50/p95:读 QUIC 自带的 RTT,每 rttSampleInterval 采一次,不额外发包。
//   - N5  stall_count / stall_total_ms:一条用户流发出请求后 stallReportAfter 没拿到响应记一次。
//     只统计,不影响 realm_stall.go 里 8 秒判僵死的动作。
//   - 路径切换(C4 path_switches[]):当前连接真正换了地址族(v4 / v6 / relay)时发一条。
//
// 约束:只记录事实,不改任何控制流;回调不得阻塞。未开启(回调为 nil 或 QualityEnabled
// 返回 false)时不建 tracker、不起 goroutine。

import (
	"context"
	"errors"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/quic-go"
)

const (
	// qualityWindow 是 N1b、N2 的窗口:从连接就绪算起。
	qualityWindow = 30 * time.Second
	// probeCandidateWindow:按域名认出的"疑似探测"流,只在就绪后这段时间内当探测排除;
	// 之后同名域名的流按用户流算(用户自己也会访问 baidu、qq)。
	// 取整个 N2 窗口:N1 改为"30 秒内成功一次就算"后,App 的重试会分布在整个 30 秒里
	// (Apple 12-06 核对:现行 3 次重试的第 3 次约在第 13 秒)。代价是用户自己在头 30 秒
	// 访问探测域名不算用户流,这本来就是 kernel_approx 的近似误差,专用探测域名建好后消除。
	probeCandidateWindow = qualityWindow
	// rttSampleInterval / maxRTTSamples:N4b 采样节奏与上限(约 5.6 小时,超过后只保留前面的)。
	rttSampleInterval = 10 * time.Second
	maxRTTSamples     = 2048
)

// stallReportAfter 是 N5 的阈值(共用约定:5 秒没有下行)。变量只为测试能缩短。
var stallReportAfter = 5 * time.Second

// FlowClass 是 kernel 侧对一条流的归类,经 ctx 传进 DialConn / ListenPacket。
type FlowClass uint8

const (
	// FlowUser:用户流,且归类有依据(查到了连接归属)。ctx 里没有归类时也按它算。
	FlowUser FlowClass = iota
	// FlowUserApprox:按用户流算,但没有查到连接归属,只是域名不像探测。
	FlowUserApprox
	// FlowExcluded:确定不是用户流(内核自己发起的测速 / DNS,或 App 自己发起的连接)。
	FlowExcluded
	// FlowProbeCandidate:域名命中了探测地址表,但没有查到归属。就绪后 probeCandidateWindow
	// 内当探测排除,之后当用户流;两种情况都标近似。
	FlowProbeCandidate
)

type flowClassKey struct{}

// ContextWithFlowClass 给一次拨号标上归类。
func ContextWithFlowClass(ctx context.Context, class FlowClass) context.Context {
	return context.WithValue(ctx, flowClassKey{}, class)
}

func flowClassFromContext(ctx context.Context) FlowClass {
	if ctx == nil {
		return FlowUser
	}
	if class, ok := ctx.Value(flowClassKey{}).(FlowClass); ok {
		return class
	}
	return FlowUser
}

// ConnQualityReport 是一条 QUIC 连接结束(关闭或被替换后排空关闭)时的质量数据。
type ConnQualityReport struct {
	// Realm:住宅面(realm)连接。false = 标准面直连节点。
	Realm bool
	// Family:"v4" / "v6" / "relay";标准面为空。
	Family   string
	ReadyAt  time.Time
	Duration time.Duration
	// FirstResponseOK / FirstResponse:N1b。窗口内没有用户流拿到响应时 OK=false。
	FirstResponseOK bool
	FirstResponse   time.Duration
	// UserTraffic30s:N2。UserTrafficApprox:窗口内有流的归类只靠域名(没查到连接归属)。
	UserTraffic30s    bool
	UserTrafficApprox bool
	// RTTP50 / RTTP95:N4b,RTTSamples=0 时无值。
	RTTP50     time.Duration
	RTTP95     time.Duration
	RTTSamples int
	// StallCount / StallTotal:N5。StallTotal 只算超过阈值之后等的那段。
	StallCount int
	StallTotal time.Duration
	// CloseReason:stall / direct_unverified / switched / network_change / idle_timeout / closed / conn_closed。
	CloseReason string
}

// PathSwitch 是当前连接换了地址族的事件。From / To 取 "punch_v4" / "punch_v6" / "relay"。
type PathSwitch struct {
	At     time.Time
	From   string
	To     string
	Reason string
}

// connQuality 挂在 clientQUICConnection 上(未开启时为 nil)。
type connQuality struct {
	readyAt time.Time

	access          sync.Mutex
	firstResponse   time.Duration
	firstResponseOK bool
	userTraffic     bool
	approx          bool
	stallCount      int
	stallTotal      time.Duration
	rtts            []time.Duration
}

func newConnQuality() *connQuality {
	return &connQuality{readyAt: time.Now()}
}

// flowOpened 记一条新流,返回它是否按用户流统计(N1b、N5 只看用户流)。
func (q *connQuality) flowOpened(class FlowClass) bool {
	now := time.Now()
	sinceReady := now.Sub(q.readyAt)
	inWindow := sinceReady <= qualityWindow
	user := true
	approx := false
	switch class {
	case FlowExcluded:
		user = false
	case FlowUserApprox:
		approx = true
	case FlowProbeCandidate:
		approx = true
		user = sinceReady > probeCandidateWindow
	}
	if inWindow {
		q.access.Lock()
		if user {
			q.userTraffic = true
		}
		if approx {
			q.approx = true
		}
		q.access.Unlock()
	}
	return user
}

func (q *connQuality) responseReceived(at time.Time) {
	sinceReady := at.Sub(q.readyAt)
	if sinceReady > qualityWindow {
		return
	}
	q.access.Lock()
	if !q.firstResponseOK {
		q.firstResponseOK = true
		q.firstResponse = sinceReady
	}
	q.access.Unlock()
}

func (q *connQuality) stallStarted() {
	q.access.Lock()
	q.stallCount++
	q.access.Unlock()
}

func (q *connQuality) stallEnded(waited time.Duration) {
	if waited <= 0 {
		return
	}
	q.access.Lock()
	q.stallTotal += waited
	q.access.Unlock()
}

func (q *connQuality) sampleRTT(conn *quic.Conn) {
	rtt := conn.ConnectionStats().LatestRTT
	if rtt <= 0 {
		return
	}
	q.access.Lock()
	if len(q.rtts) < maxRTTSamples {
		q.rtts = append(q.rtts, rtt)
	}
	q.access.Unlock()
}

func (q *connQuality) report(realmConn bool, family string, closeReason string) ConnQualityReport {
	q.access.Lock()
	defer q.access.Unlock()
	report := ConnQualityReport{
		Realm:             realmConn,
		Family:            family,
		ReadyAt:           q.readyAt,
		Duration:          time.Since(q.readyAt),
		FirstResponseOK:   q.firstResponseOK,
		FirstResponse:     q.firstResponse,
		UserTraffic30s:    q.userTraffic,
		UserTrafficApprox: q.approx,
		RTTSamples:        len(q.rtts),
		StallCount:        q.stallCount,
		StallTotal:        q.stallTotal,
		CloseReason:       closeReason,
	}
	if len(q.rtts) > 0 {
		sorted := append([]time.Duration(nil), q.rtts...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
		report.RTTP50 = percentile(sorted, 50)
		report.RTTP95 = percentile(sorted, 95)
	}
	return report
}

// percentile 取最近秩(nearest-rank)分位数。sorted 必须非空且升序。
func percentile(sorted []time.Duration, p int) time.Duration {
	rank := (p*len(sorted) + 99) / 100
	if rank < 1 {
		rank = 1
	}
	return sorted[rank-1]
}

// streamQuality 挂在单条用户流上。
type streamQuality struct {
	conn        *connQuality
	readStarted atomic.Bool
	responded   atomic.Bool
	stalled     atomic.Bool
	ended       atomic.Bool
	stallFrom   atomic.Int64 // UnixNano,stalled 后有效
	timer       atomic.Pointer[time.Timer]
}

func (s *streamQuality) requestSent() {
	s.timer.Store(time.AfterFunc(stallReportAfter, func() {
		if s.responded.Load() || !s.readStarted.Load() || s.ended.Load() {
			return
		}
		s.stallFrom.Store(time.Now().UnixNano())
		s.stalled.Store(true)
		s.conn.stallStarted()
	}))
}

func (s *streamQuality) responseReceived() {
	now := time.Now()
	if !s.responded.CompareAndSwap(false, true) {
		return
	}
	s.conn.responseReceived(now)
	s.finish(now)
}

func (s *streamQuality) closed() {
	s.finish(time.Now())
}

func (s *streamQuality) finish(now time.Time) {
	if !s.ended.CompareAndSwap(false, true) {
		return
	}
	if timer := s.timer.Load(); timer != nil {
		timer.Stop()
	}
	if s.stalled.Load() {
		s.conn.stallEnded(now.Sub(time.Unix(0, s.stallFrom.Load())))
	}
}

// qualityEnabled 报告是否要为新连接建 tracker。
func (c *Client) qualityEnabled() bool {
	if c.onConnQuality == nil {
		return false
	}
	return c.qualityGate == nil || c.qualityGate()
}

// attachQuality 给新建立的连接挂上质量统计,并在连接结束时输出一份报告。
func (c *Client) attachQuality(conn *clientQUICConnection) {
	if !c.qualityEnabled() {
		return
	}
	quality := newConnQuality()
	conn.quality = quality
	conn.qualityDone = make(chan struct{})
	report := c.onConnQuality
	realmConn := c.realmOptions != nil
	finish := func() {
		defer close(conn.qualityDone)
		if conn.served.Load() {
			report(quality.report(realmConn, conn.family, c.connCloseReason(conn)))
		}
	}
	go func() {
		ticker := time.NewTicker(rttSampleInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				quality.sampleRTT(conn.quicConn)
			case <-conn.quicConn.Context().Done():
				finish()
				return
			case <-conn.connDone:
				finish()
				return
			}
		}
	}()
}

// qualityFlushTimeout:出站关闭时最多等当前连接的报告这么久。
const qualityFlushTimeout = time.Second

// awaitQualityReport 等 conn 的质量报告发出(出站关闭时用)。
// 不等的话,Windows 进程模式下进程随即退出,每次会话最后一条连接的报告都会丢。
func awaitQualityReport(conn *clientQUICConnection) {
	if conn == nil || conn.qualityDone == nil {
		return
	}
	timer := time.NewTimer(qualityFlushTimeout)
	defer timer.Stop()
	select {
	case <-conn.qualityDone:
	case <-timer.C:
	}
}

// connCloseReason 是 conn 的结束原因,加上客户端知道的网络状态:
// 关 Wi-Fi 后内核先收到"没有默认网卡"(网络暂停,但不会重置出站),连接在无网期间
// 才因写失败或空闲超时结束,错误本身不一定看得出是断网(安卓真机 12-06,相隔约 9.5 秒)。
// 出站关闭(closed)仍记 closed。
func (c *Client) connCloseReason(conn *clientQUICConnection) string {
	reason := conn.closeReason()
	if reason != "closed" && reason != "network_change" && c.networkDown != nil && c.networkDown() {
		return "network_change"
	}
	return reason
}

// closeReason 把连接结束的原因归成短码。
func (c *clientQUICConnection) closeReason() string {
	var err error
	select {
	case <-c.connDone:
		err = c.connErr
	default:
	}
	if err == nil {
		err = context.Cause(c.quicConn.Context())
	}
	return classifyCloseReason(err)
}

func classifyCloseReason(err error) string {
	if err == nil {
		return "conn_closed"
	}
	var idleErr *quic.IdleTimeoutError
	if errors.As(err, &idleErr) {
		return "idle_timeout"
	}
	// 出站关闭,或客户端生命周期 ctx 被取消(内核停止)。
	if errors.Is(err, os.ErrClosed) || errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) {
		return "closed"
	}
	// 网卡没了(关 Wi-Fi、切网):套接字写失败,quic-go 用这个错误关连接,
	// 往往早于内核收到网络变化通知(InterfaceUpdated → ResetConnection)。
	if isNetworkGoneError(err) {
		return "network_change"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, AppResetMessage):
		return "app_reset"
	case strings.Contains(msg, "connection stalled"):
		return "stall"
	case strings.Contains(msg, "direct connection unverified"):
		return "direct_unverified"
	case strings.Contains(msg, "switched to direct"):
		return "switched"
	case strings.Contains(msg, "network changed"):
		return "network_change"
	}
	return "conn_closed"
}

// AppResetMessage 是 App 主动复位住宅面连接时的错误原文(Clash API POST /otun/realm/reset、
// libbox CommandServer.ResetRealmConnections),结束原因记 app_reset(issue #12 A2)。
const AppResetMessage = "app reset"

func isNetworkGoneError(err error) bool {
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.ENETDOWN) ||
		errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.EADDRNOTAVAIL) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "network is unreachable") ||
		strings.Contains(msg, "network is down") ||
		strings.Contains(msg, "can't assign requested address") ||
		strings.Contains(msg, "cannot assign requested address")
}

func pathName(family string) string {
	switch family {
	case "v4":
		return "punch_v4"
	case "v6":
		return "punch_v6"
	case "relay":
		return "relay"
	}
	return ""
}

// notePathLocked 记下新的当前连接的地址族,地址族变了就返回一条切换事件(调用方持有 connAccess)。
// reason 为空时用上一条连接的结束原因。只对 realm 连接生效。
func (c *Client) notePathLocked(old, next *clientQUICConnection, reason string) *PathSwitch {
	if c.realmOptions == nil || next == nil || next.family == "" {
		return nil
	}
	previous := c.pathFamily
	c.pathFamily = next.family
	if previous == "" || previous == next.family {
		return nil
	}
	if reason == "" {
		if old != nil {
			reason = c.connCloseReason(old)
		} else if c.pathResetReason != "" {
			reason = c.pathResetReason
		} else {
			reason = "conn_closed"
		}
	}
	return &PathSwitch{At: time.Now(), From: pathName(previous), To: pathName(next.family), Reason: reason}
}

func (c *Client) emitPathSwitch(event *PathSwitch) {
	if event != nil && c.onPathSwitch != nil {
		c.onPathSwitch(*event)
	}
}
