package hysteria2

import (
	"context"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/qlog"
	"github.com/sagernet/quic-go/qlogwriter"
)

// ★住宅面握手诊断(issue #16 KR1)。
//
// 12-07/12-11 的中继日志里,失败的握手都是"客户端→节点 4 包 / 5152 B 后静默、节点被反放大
// 上限卡在 ~14 KB",后端只能看到中继和节点两侧。本文件在客户端这一侧,对每一次住宅面握手
// (直连和中继都经过 realmHandshake)记一行汇总:
//
//   - socket 层(混淆层之上、QUIC 之下):每次收发的时刻与大小、写入耗时、读写错误。
//     能分清"包没发出去 / 写被卡住"与"包发出去了但没回音"。
//   - QUIC 层(quic-go qlog 事件):各类型包的收发数、被丢弃的原因(解密失败、连接 ID 不认识…)、
//     连接关闭的发起方与原因。能分清"回包到了但被丢掉"与"回包根本没到"。
//
// 只记握手期间:握手结束(成功或失败)后 stop(),之后每个包只多一次原子读。
// 汇总失败时 Warn、成功时 Debug,一次握手一行,不刷屏。

const (
	handshakeTraceMaxEvents = 40                    // 逐包明细最多记这么多条,其余只计数
	handshakeTraceSlowWrite = 50 * time.Millisecond // 单次写超过这个时长单独计数
)

type handshakeTrace struct {
	start   time.Time
	stopped atomic.Bool

	mu sync.Mutex
	// socket 层
	txPkts, txBytes, rxPkts, rxBytes int
	slowWrites                       int
	maxWrite                         time.Duration
	writeErr, readErr                string
	lastTx, lastRx                   time.Duration
	events                           []string
	dropped                          int // 超过上限没记明细的事件数
	// QUIC 层
	sent     map[string]int
	received map[string]int
	drops    map[string]int
	closed   string
}

func newHandshakeTrace() *handshakeTrace {
	return &handshakeTrace{
		start:    time.Now(),
		sent:     map[string]int{},
		received: map[string]int{},
		drops:    map[string]int{},
	}
}

func (t *handshakeTrace) since() time.Duration { return time.Since(t.start) }

func (t *handshakeTrace) addEventLocked(s string) {
	if len(t.events) < handshakeTraceMaxEvents {
		t.events = append(t.events, s)
	} else {
		t.dropped++
	}
}

func (t *handshakeTrace) stop() { t.stopped.Store(true) }

// quicConfig 返回挂了本 trace 的 QUIC 配置副本(不改共享的 c.quicConfig)。
func (t *handshakeTrace) quicConfig(base *quic.Config) *quic.Config {
	config := base.Clone()
	config.Tracer = func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
		return handshakeQlogTrace{t}
	}
	return config
}

// wrap 在混淆层之上包一层计时;放在混淆层之上是为了不改变 Salamander 选用的写路径。
func (t *handshakeTrace) wrap(conn net.PacketConn) net.PacketConn {
	return &handshakeTraceConn{PacketConn: conn, trace: t}
}

type handshakeTraceConn struct {
	net.PacketConn
	trace *handshakeTrace
}

func (c *handshakeTraceConn) Upstream() any { return c.PacketConn }

func (c *handshakeTraceConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	t := c.trace
	if t.stopped.Load() {
		return c.PacketConn.WriteTo(p, addr)
	}
	begin := time.Now()
	n, err := c.PacketConn.WriteTo(p, addr)
	took := time.Since(begin)
	at := begin.Sub(t.start)
	t.mu.Lock()
	t.txPkts++
	t.txBytes += len(p)
	t.lastTx = at
	if took > t.maxWrite {
		t.maxWrite = took
	}
	event := "+" + ms(at) + " tx" + strconv.Itoa(len(p))
	if took >= handshakeTraceSlowWrite {
		t.slowWrites++
		event += "(w" + ms(took) + ")"
	}
	if err != nil {
		if t.writeErr == "" {
			t.writeErr = err.Error()
		}
		event += "(err)"
	}
	t.addEventLocked(event)
	t.mu.Unlock()
	return n, err
}

func (c *handshakeTraceConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	t := c.trace
	if t.stopped.Load() {
		return n, addr, err
	}
	at := t.since()
	t.mu.Lock()
	if err != nil {
		if t.readErr == "" {
			t.readErr = err.Error()
		}
	} else {
		t.rxPkts++
		t.rxBytes += n
		t.lastRx = at
		t.addEventLocked("+" + ms(at) + " rx" + strconv.Itoa(n))
	}
	t.mu.Unlock()
	return n, addr, err
}

type handshakeQlogTrace struct{ t *handshakeTrace }

func (q handshakeQlogTrace) AddProducer() qlogwriter.Recorder { return handshakeQlogRecorder(q) }
func (handshakeQlogTrace) SupportsSchemas(string) bool        { return true }

type handshakeQlogRecorder struct{ t *handshakeTrace }

func (handshakeQlogRecorder) Close() error { return nil }

func (r handshakeQlogRecorder) RecordEvent(event qlogwriter.Event) {
	t := r.t
	if t.stopped.Load() {
		return
	}
	switch e := event.(type) {
	case qlog.PacketSent:
		t.mu.Lock()
		t.sent[string(e.Header.PacketType)]++
		t.mu.Unlock()
	case qlog.PacketReceived:
		t.mu.Lock()
		t.received[string(e.Header.PacketType)]++
		t.mu.Unlock()
	case qlog.PacketDropped:
		key := string(e.Trigger)
		if e.Header.PacketType != "" {
			key = string(e.Header.PacketType) + ":" + key
		}
		t.mu.Lock()
		t.drops[key]++
		t.addEventLocked("+" + ms(t.since()) + " drop " + key)
		t.mu.Unlock()
	case qlog.ConnectionClosed:
		closed := string(e.Initiator)
		if e.Trigger != "" {
			closed += "/" + string(e.Trigger)
		}
		if e.Reason != "" {
			closed += "/" + e.Reason
		}
		t.mu.Lock()
		t.closed = closed
		t.mu.Unlock()
	}
}

// summary 一行汇总,形如:
//
//	took=15.0s sock tx=4/5152B rx=17/13909B last_tx=+0.31s last_rx=+4.2s max_write=0ms |
//	quic sent{initial=4} recv{initial=2,handshake=5} drop{handshake:payload_decrypt_error=3} closed=local |
//	+0ms tx1280 +0ms tx1280 +205ms tx1280 ...
func (t *handshakeTrace) summary() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var b strings.Builder
	b.WriteString("took=" + ms(t.since()))
	b.WriteString(" sock tx=" + strconv.Itoa(t.txPkts) + "/" + strconv.Itoa(t.txBytes) + "B")
	b.WriteString(" rx=" + strconv.Itoa(t.rxPkts) + "/" + strconv.Itoa(t.rxBytes) + "B")
	if t.txPkts > 0 {
		b.WriteString(" last_tx=+" + ms(t.lastTx))
	}
	if t.rxPkts > 0 {
		b.WriteString(" last_rx=+" + ms(t.lastRx))
	}
	b.WriteString(" max_write=" + ms(t.maxWrite))
	if t.slowWrites > 0 {
		b.WriteString(" slow_writes=" + strconv.Itoa(t.slowWrites))
	}
	if t.writeErr != "" {
		b.WriteString(" write_err=" + strconv.Quote(t.writeErr))
	}
	if t.readErr != "" {
		b.WriteString(" read_err=" + strconv.Quote(t.readErr))
	}
	b.WriteString(" | quic sent" + countMap(t.sent) + " recv" + countMap(t.received))
	if len(t.drops) > 0 {
		b.WriteString(" drop" + countMap(t.drops))
	}
	if t.closed != "" {
		b.WriteString(" closed=" + t.closed)
	}
	if len(t.events) > 0 {
		b.WriteString(" | " + strings.Join(t.events, " "))
		if t.dropped > 0 {
			b.WriteString(" (+" + strconv.Itoa(t.dropped) + " more)")
		}
	}
	return b.String()
}

func countMap(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys) // 固定顺序,便于 grep 和比对
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+strconv.Itoa(m[k]))
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func ms(d time.Duration) string {
	if d >= 10*time.Second {
		return strconv.FormatFloat(d.Seconds(), 'f', 1, 64) + "s"
	}
	return strconv.FormatInt(d.Milliseconds(), 10) + "ms"
}
