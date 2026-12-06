package tuic

// conn_quality.go —— 每条 TUIC QUIC 连接的到节点延迟(服务质量对齐 v0.3,2026-12-06,
// otun-service-quality 共用约定 §7 N4b)。读 QUIC 自带的 RTT,每 rttSampleInterval 采一次,
// 不额外发包。TUIC 只给 N4b:N1b、N2、N5 只在 hysteria2 上做(见 hysteria2/conn_quality.go)。
//
// 约束:只记录,不改控制流;未开启时不起 goroutine。只有当过 Client 当前连接的才报。

import (
	"context"
	"errors"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
)

const (
	rttSampleInterval = 10 * time.Second
	maxRTTSamples     = 2048
)

// ConnRTTReport 是一条 TUIC 连接结束时的报告。
type ConnRTTReport struct {
	Duration   time.Duration
	RTTP50     time.Duration
	RTTP95     time.Duration
	RTTSamples int
	// CloseReason:idle_timeout / closed / conn_closed。
	CloseReason string
}

type rttTracker struct {
	readyAt time.Time
	access  sync.Mutex
	rtts    []time.Duration
}

func (t *rttTracker) sample(conn *quic.Conn) {
	rtt := conn.ConnectionStats().LatestRTT
	if rtt <= 0 {
		return
	}
	t.access.Lock()
	if len(t.rtts) < maxRTTSamples {
		t.rtts = append(t.rtts, rtt)
	}
	t.access.Unlock()
}

func (t *rttTracker) report(closeReason string) ConnRTTReport {
	t.access.Lock()
	defer t.access.Unlock()
	report := ConnRTTReport{
		Duration:    time.Since(t.readyAt),
		RTTSamples:  len(t.rtts),
		CloseReason: closeReason,
	}
	if len(t.rtts) > 0 {
		sorted := append([]time.Duration(nil), t.rtts...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
		report.RTTP50 = percentile(sorted, 50)
		report.RTTP95 = percentile(sorted, 95)
	}
	return report
}

// percentile 取最近秩分位数;sorted 非空、升序。
func percentile(sorted []time.Duration, p int) time.Duration {
	rank := (p*len(sorted) + 99) / 100
	if rank < 1 {
		rank = 1
	}
	return sorted[rank-1]
}

// attachRTT 在连接成为当前连接时调用(completeOffer)。
func (c *Client) attachRTT(conn *clientQUICConnection) {
	if c.onConnQuality == nil || (c.qualityGate != nil && !c.qualityGate()) {
		return
	}
	tracker := &rttTracker{readyAt: time.Now()}
	report := c.onConnQuality
	conn.rttDone = make(chan struct{})
	go func() {
		defer close(conn.rttDone)
		ticker := time.NewTicker(rttSampleInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				tracker.sample(conn.quicConn)
			case <-conn.quicConn.Context().Done():
				report(tracker.report(conn.closeReason()))
				return
			case <-conn.connDone:
				report(tracker.report(conn.closeReason()))
				return
			}
		}
	}()
}

// awaitRTTReport 最多等 1 秒,让 conn 的延迟报告发出(出站关闭时用)。
func awaitRTTReport(conn *clientQUICConnection) {
	if conn.rttDone == nil {
		return
	}
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case <-conn.rttDone:
	case <-timer.C:
	}
}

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
	var idleErr *quic.IdleTimeoutError
	switch {
	case err == nil:
		return "conn_closed"
	case errors.As(err, &idleErr):
		return "idle_timeout"
	case errors.Is(err, os.ErrClosed), errors.Is(err, net.ErrClosed), errors.Is(err, context.Canceled):
		return "closed"
	case strings.Contains(err.Error(), AppResetMessage):
		return "app_reset"
	}
	return "conn_closed"
}

// AppResetMessage 是 App 主动复位住宅面连接时的错误原文,结束原因记 app_reset(issue #12)。
const AppResetMessage = "app reset"
