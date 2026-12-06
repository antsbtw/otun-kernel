package hysteria2

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/hysteria2/realm"
	E "github.com/sagernet/sing/common/exceptions"
)

func TestFlowClassDefaultsToUser(t *testing.T) {
	if got := flowClassFromContext(context.Background()); got != FlowUser {
		t.Fatalf("got %v, want FlowUser", got)
	}
	ctx := ContextWithFlowClass(context.Background(), FlowExcluded)
	if got := flowClassFromContext(ctx); got != FlowExcluded {
		t.Fatalf("got %v, want FlowExcluded", got)
	}
}

func TestFlowOpenedClassification(t *testing.T) {
	q := newConnQuality()
	if q.flowOpened(FlowExcluded) {
		t.Fatal("excluded flow counted as user")
	}
	if r := q.report(true, "v4", ""); r.UserTraffic30s || r.UserTrafficApprox {
		t.Fatalf("excluded flow must not mark user traffic: %+v", r)
	}
	// 探测候选:窗口内排除,但标近似。
	if q.flowOpened(FlowProbeCandidate) {
		t.Fatal("probe candidate inside window counted as user")
	}
	if r := q.report(true, "v4", ""); r.UserTraffic30s || !r.UserTrafficApprox {
		t.Fatalf("probe candidate: want approx without user traffic, got %+v", r)
	}
	if !q.flowOpened(FlowUser) {
		t.Fatal("user flow not counted")
	}
	if r := q.report(true, "v4", ""); !r.UserTraffic30s {
		t.Fatalf("user flow must mark user traffic: %+v", r)
	}
}

func TestProbeCandidateAfterWindowIsUser(t *testing.T) {
	q := &connQuality{readyAt: time.Now().Add(-probeCandidateWindow - time.Second)}
	if !q.flowOpened(FlowProbeCandidate) {
		t.Fatal("probe candidate after window should count as user")
	}
}

func TestFlowsAfterQualityWindowDoNotMarkTraffic(t *testing.T) {
	q := &connQuality{readyAt: time.Now().Add(-qualityWindow - time.Second)}
	q.flowOpened(FlowUser)
	q.responseReceived(time.Now())
	r := q.report(true, "relay", "")
	if r.UserTraffic30s || r.FirstResponseOK {
		t.Fatalf("flows after 30s window must not count: %+v", r)
	}
}

func TestFirstResponseKeepsEarliest(t *testing.T) {
	q := newConnQuality()
	q.responseReceived(q.readyAt.Add(300 * time.Millisecond))
	q.responseReceived(q.readyAt.Add(900 * time.Millisecond))
	r := q.report(true, "v6", "")
	if !r.FirstResponseOK || r.FirstResponse != 300*time.Millisecond {
		t.Fatalf("got %+v", r)
	}
}

func TestPercentileNearestRank(t *testing.T) {
	var sorted []time.Duration
	for i := 1; i <= 100; i++ {
		sorted = append(sorted, time.Duration(i)*time.Millisecond)
	}
	if got := percentile(sorted, 50); got != 50*time.Millisecond {
		t.Fatalf("p50 = %v", got)
	}
	if got := percentile(sorted, 95); got != 95*time.Millisecond {
		t.Fatalf("p95 = %v", got)
	}
	one := []time.Duration{7 * time.Millisecond}
	if percentile(one, 50) != one[0] || percentile(one, 95) != one[0] {
		t.Fatal("single sample percentile")
	}
}

func withStallThreshold(t *testing.T, d time.Duration) {
	old := stallReportAfter
	stallReportAfter = d
	t.Cleanup(func() { stallReportAfter = old })
}

func TestStreamStallCountedAndTimed(t *testing.T) {
	withStallThreshold(t, 20*time.Millisecond)
	q := newConnQuality()
	s := &streamQuality{conn: q}
	s.readStarted.Store(true)
	s.requestSent()
	time.Sleep(80 * time.Millisecond)
	s.responseReceived()
	r := q.report(true, "v4", "")
	if r.StallCount != 1 {
		t.Fatalf("stall count = %d", r.StallCount)
	}
	if r.StallTotal < 30*time.Millisecond {
		t.Fatalf("stall total too small: %v", r.StallTotal)
	}
}

func TestStreamNoStallWhenAnsweredInTime(t *testing.T) {
	withStallThreshold(t, 50*time.Millisecond)
	q := newConnQuality()
	s := &streamQuality{conn: q}
	s.readStarted.Store(true)
	s.requestSent()
	s.responseReceived()
	time.Sleep(80 * time.Millisecond)
	if r := q.report(true, "v4", ""); r.StallCount != 0 || r.StallTotal != 0 {
		t.Fatalf("unexpected stall: %+v", r)
	}
}

func TestStreamNotReadingIsNotStall(t *testing.T) {
	withStallThreshold(t, 20*time.Millisecond)
	q := newConnQuality()
	s := &streamQuality{conn: q}
	s.requestSent()
	time.Sleep(60 * time.Millisecond)
	s.closed()
	if r := q.report(true, "v4", ""); r.StallCount != 0 {
		t.Fatalf("stream nobody read must not count: %+v", r)
	}
}

func TestStreamClosedWhileStalledAddsDuration(t *testing.T) {
	withStallThreshold(t, 20*time.Millisecond)
	q := newConnQuality()
	s := &streamQuality{conn: q}
	s.readStarted.Store(true)
	s.requestSent()
	time.Sleep(70 * time.Millisecond)
	s.closed()
	s.closed() // 重复关闭只算一次
	r := q.report(true, "v4", "")
	if r.StallCount != 1 || r.StallTotal <= 0 {
		t.Fatalf("got %+v", r)
	}
}

func TestClassifyCloseReason(t *testing.T) {
	cases := map[string]error{
		"stall":             E.New("realm: connection stalled"),
		"direct_unverified": E.New("realm: direct connection unverified"),
		"switched":          E.New("realm: switched to direct"),
		"network_change":    E.New("network changed"),
		"app_reset":         E.New(AppResetMessage),
		"closed":            os.ErrClosed,
		"closed ":           context.Canceled,
		"conn_closed":       errors.New("something else"),
		// 关 Wi-Fi:套接字写失败的错误早于 InterfaceUpdated 到达。
		"network_change  ":   &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendmsg", syscall.ENETUNREACH)},
		"network_change   ":  &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendto", syscall.EADDRNOTAVAIL)},
		"network_change    ": errors.New("write udp 10.0.0.2:5000->1.2.3.4:443: sendmsg: network is unreachable"),
	}
	for want, err := range cases {
		want = strings.TrimSpace(want)
		if got := classifyCloseReason(err); got != want {
			t.Errorf("%v: got %q want %q", err, got, want)
		}
	}
	if classifyCloseReason(nil) != "conn_closed" {
		t.Error("nil error")
	}
}

func TestNotePathLocked(t *testing.T) {
	c := &Client{realmOptions: nil}
	if c.notePathLocked(nil, &clientQUICConnection{family: "v4"}, "") != nil {
		t.Fatal("non-realm client must not emit path switch")
	}
}

func closedConn(family string, err error) *clientQUICConnection {
	conn := &clientQUICConnection{family: family, connDone: make(chan struct{}), connErr: err}
	close(conn.connDone)
	return conn
}

func TestNotePathLockedRealm(t *testing.T) {
	c := &Client{realmOptions: &realm.Options{}}
	first := &clientQUICConnection{family: "v4"}
	if ev := c.notePathLocked(nil, first, ""); ev != nil {
		t.Fatalf("first connection is not a switch: %+v", ev)
	}
	// 同地址族重连不是切换。
	if ev := c.notePathLocked(closedConn("v4", E.New("realm: connection stalled")), &clientQUICConnection{family: "v4"}, ""); ev != nil {
		t.Fatalf("same family is not a switch: %+v", ev)
	}
	ev := c.notePathLocked(closedConn("v4", E.New("realm: connection stalled")), &clientQUICConnection{family: "relay"}, "")
	if ev == nil || ev.From != "punch_v4" || ev.To != "relay" || ev.Reason != "stall" {
		t.Fatalf("got %+v", ev)
	}
	ev = c.notePathLocked(nil, &clientQUICConnection{family: "v6"}, "direct_verified")
	if ev == nil || ev.From != "relay" || ev.To != "punch_v6" || ev.Reason != "direct_verified" {
		t.Fatalf("got %+v", ev)
	}
	// ResetConnection 后没有旧连接,原因取 pathResetReason。
	c.pathResetReason = "network_change"
	ev = c.notePathLocked(nil, &clientQUICConnection{family: "relay"}, "")
	if ev == nil || ev.Reason != "network_change" {
		t.Fatalf("got %+v", ev)
	}
}

func TestConnCloseReasonNetworkDown(t *testing.T) {
	newConn := func(err error) *clientQUICConnection {
		conn := &clientQUICConnection{connDone: make(chan struct{}), connErr: err}
		close(conn.connDone)
		return conn
	}
	down := false
	c := &Client{networkDown: func() bool { return down }}
	if got := c.connCloseReason(newConn(errors.New("something else"))); got != "conn_closed" {
		t.Fatalf("network up: got %q", got)
	}
	down = true
	if got := c.connCloseReason(newConn(errors.New("something else"))); got != "network_change" {
		t.Fatalf("network down: got %q", got)
	}
	if got := c.connCloseReason(newConn(os.ErrClosed)); got != "closed" {
		t.Fatalf("outbound close must stay closed: got %q", got)
	}
	c.networkDown = nil
	if got := c.connCloseReason(newConn(errors.New("x"))); got != "conn_closed" {
		t.Fatalf("no network state: got %q", got)
	}
}
