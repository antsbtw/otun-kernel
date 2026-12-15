package group

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// fakeOutbound：测速时 up=true 就回 204，否则拨号失败。
type fakeOutbound struct {
	adapter.Outbound
	tag   string
	up    atomic.Bool
	dials atomic.Int32
}

func (o *fakeOutbound) Tag() string       { return o.tag }
func (o *fakeOutbound) Network() []string { return []string{N.NetworkTCP, N.NetworkUDP} }

func (o *fakeOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	o.dials.Add(1)
	if !o.up.Load() {
		return nil, E.New(o.tag, " down")
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		if _, err := http.ReadRequest(bufio.NewReader(server)); err != nil {
			return
		}
		_, _ = server.Write([]byte("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"))
	}()
	return client, nil
}

// fakeOutboundManager：urlTest 只用 Outbound(tag) 按名字取节点。
type fakeOutboundManager struct {
	adapter.OutboundManager
	outbounds []adapter.Outbound
}

func (m *fakeOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	for _, o := range m.outbounds {
		if o.Tag() == tag {
			return o, true
		}
	}
	return nil, false
}

func newFailoverGroup(t *testing.T, strikes int, outbounds ...adapter.Outbound) *URLTestGroup {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	g, err := NewURLTestGroup(ctx, &fakeOutboundManager{outbounds: outbounds}, log.NewNOPFactory().Logger(), outbounds, "http://probe.test/generate_204", 0, 0, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	g.failoverStrikes = strikes
	return g
}

func selectedTag(g *URLTestGroup) string {
	if g.selectedOutboundTCP == nil {
		return ""
	}
	return g.selectedOutboundTCP.Tag()
}

func TestFailoverStaysOnPrimaryUntilTwoConsecutiveFailures(t *testing.T) {
	primary := &fakeOutbound{tag: "primary"}
	backup := &fakeOutbound{tag: "backup"}
	primary.up.Store(true)
	backup.up.Store(true)
	g := newFailoverGroup(t, 2, primary, backup)

	// 还没测速：拨号用第一个（primary）。
	if o, _ := g.Select(N.NetworkTCP); o.Tag() != "primary" {
		t.Fatalf("before any check: got %s, want primary", o.Tag())
	}

	g.CheckOutbounds(true)
	if got := selectedTag(g); got != "primary" {
		t.Fatalf("both up: got %s, want primary", got)
	}

	// 第一次失败：不切。
	primary.up.Store(false)
	g.CheckOutbounds(true)
	if got := selectedTag(g); got != "primary" {
		t.Fatalf("after 1 failure: got %s, want primary", got)
	}

	// 中间测通一次：计数清零，再失败一次仍不切。
	primary.up.Store(true)
	g.CheckOutbounds(true)
	primary.up.Store(false)
	g.CheckOutbounds(true)
	if got := selectedTag(g); got != "primary" {
		t.Fatalf("failure count should reset after success: got %s", got)
	}

	// 连续第二次失败：切到 backup。
	g.CheckOutbounds(true)
	if got := selectedTag(g); got != "backup" {
		t.Fatalf("after 2 consecutive failures: got %s, want backup", got)
	}

	// primary 恢复：不切回。
	primary.up.Store(true)
	g.CheckOutbounds(true)
	g.CheckOutbounds(true)
	if got := selectedTag(g); got != "backup" {
		t.Fatalf("primary recovered: got %s, want to stay on backup", got)
	}

	// backup 连续失败两次：回到 primary。
	backup.up.Store(false)
	g.CheckOutbounds(true)
	g.CheckOutbounds(true)
	if got := selectedTag(g); got != "primary" {
		t.Fatalf("backup failed twice: got %s, want primary", got)
	}
}

func TestFailoverPrimaryDownAtStart(t *testing.T) {
	primary := &fakeOutbound{tag: "primary"}
	backup := &fakeOutbound{tag: "backup"}
	backup.up.Store(true)
	g := newFailoverGroup(t, 2, primary, backup)

	// 启动时 primary 第一次就测不通：仍留在 primary，等第二次。
	g.CheckOutbounds(true)
	if got := selectedTag(g); got != "primary" {
		t.Fatalf("1st failure at start: got %s, want primary", got)
	}
	g.CheckOutbounds(true)
	if got := selectedTag(g); got != "backup" {
		t.Fatalf("2nd failure at start: got %s, want backup", got)
	}
}

func TestFailoverIgnoresLatency(t *testing.T) {
	primary := &fakeOutbound{tag: "primary"}
	backup := &fakeOutbound{tag: "backup"}
	primary.up.Store(true)
	backup.up.Store(true)
	g := newFailoverGroup(t, 2, primary, backup)
	g.CheckOutbounds(true)
	// 人为让 backup 的记录比 primary 快很多：主备模式不看延迟。
	g.history.StoreURLTestHistory("primary", &adapter.URLTestHistory{Delay: 900})
	g.history.StoreURLTestHistory("backup", &adapter.URLTestHistory{Delay: 10})
	g.performUpdateCheck()
	if got := selectedTag(g); got != "primary" {
		t.Fatalf("latency should not matter: got %s", got)
	}
}

func TestNonFailoverModeUnchanged(t *testing.T) {
	primary := &fakeOutbound{tag: "primary"}
	backup := &fakeOutbound{tag: "backup"}
	primary.up.Store(true)
	backup.up.Store(true)
	g := newFailoverGroup(t, 0, primary, backup)
	g.CheckOutbounds(true)
	primary.up.Store(false)
	g.CheckOutbounds(true)
	if got := selectedTag(g); got != "backup" {
		t.Fatalf("plain urltest should switch after one failure: got %s", got)
	}
}

func TestFailoverNeverProbesBackupWhilePrimaryHealthy(t *testing.T) {
	primary := &fakeOutbound{tag: "primary"}
	backup := &fakeOutbound{tag: "backup"}
	primary.up.Store(true)
	backup.up.Store(true)
	g := newFailoverGroup(t, 2, primary, backup)
	for range 5 {
		g.CheckOutbounds(true)
	}
	// 中间失败一次（未判死）也不去测备用。
	primary.up.Store(false)
	g.CheckOutbounds(true)
	primary.up.Store(true)
	g.CheckOutbounds(true)
	if n := backup.dials.Load(); n != 0 {
		t.Fatalf("backup probed %d times while primary healthy, want 0", n)
	}
	if n := primary.dials.Load(); n != 7 {
		t.Fatalf("primary probed %d times, want 7", n)
	}
}

func TestFailoverSwitchesWithoutProbingBackupFirst(t *testing.T) {
	primary := &fakeOutbound{tag: "primary"}
	backup := &fakeOutbound{tag: "backup"}
	g := newFailoverGroup(t, 2, primary, backup)
	g.CheckOutbounds(true)
	g.CheckOutbounds(true)
	if got := selectedTag(g); got != "backup" {
		t.Fatalf("got %s, want backup", got)
	}
	if n := backup.dials.Load(); n != 0 {
		t.Fatalf("backup probed %d times before switching, want 0", n)
	}

	// 切过去之后只测备用，不再测主节点。
	backup.up.Store(true)
	primaryDials := primary.dials.Load()
	g.CheckOutbounds(true)
	g.CheckOutbounds(true)
	if n := primary.dials.Load() - primaryDials; n != 0 {
		t.Fatalf("primary probed %d times while on backup, want 0", n)
	}
	if n := backup.dials.Load(); n != 2 {
		t.Fatalf("backup probed %d times after switching, want 2", n)
	}
}

func TestFailoverAllDownReturnsToPrimary(t *testing.T) {
	primary := &fakeOutbound{tag: "primary"}
	backup := &fakeOutbound{tag: "backup"}
	g := newFailoverGroup(t, 2, primary, backup)
	g.CheckOutbounds(true)
	g.CheckOutbounds(true) // primary 判死 → backup
	g.CheckOutbounds(true)
	g.CheckOutbounds(true) // backup 也判死 → 回 primary 重新计数
	if got := selectedTag(g); got != "primary" {
		t.Fatalf("all down: got %s, want primary", got)
	}
	// 回到 primary 后重新计数：再失败一次不切。
	g.CheckOutbounds(true)
	if got := selectedTag(g); got != "primary" {
		t.Fatalf("strikes should restart after reset: got %s", got)
	}
}

// 健康检查组（普通 urltest）把主备组当成员：只测主备组当前节点，失败同样计入主备组。
func TestHealthGroupProbesOnlyCurrentNodeAndDrivesFailover(t *testing.T) {
	primary := &fakeOutbound{tag: "primary"}
	backup := &fakeOutbound{tag: "backup"}
	primary.up.Store(true)
	backup.up.Store(true)
	failover := newFailoverGroup(t, 2, primary, backup)
	failover.performUpdateCheck()
	proxy := &URLTest{
		Adapter: outbound.NewAdapter(C.TypeURLTest, "proxy", []string{N.NetworkTCP, N.NetworkUDP}, []string{"primary", "backup"}),
		group:   failover,
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	health, err := NewURLTestGroup(ctx, &fakeOutboundManager{outbounds: []adapter.Outbound{primary, backup, proxy}},
		log.NewNOPFactory().Logger(), []adapter.Outbound{proxy}, "http://probe.test/generate_204", 0, 0, 0, false)
	if err != nil {
		t.Fatal(err)
	}

	health.CheckOutbounds(true)
	if n := backup.dials.Load(); n != 0 {
		t.Fatalf("health check probed backup %d times, want 0", n)
	}

	// 健康检查连续失败两次：主备组切到 backup，之后健康检查测的是 backup。
	primary.up.Store(false)
	health.CheckOutbounds(true)
	if got := selectedTag(failover); got != "primary" {
		t.Fatalf("after 1 health failure: got %s, want primary", got)
	}
	health.CheckOutbounds(true)
	if got := selectedTag(failover); got != "backup" {
		t.Fatalf("after 2 health failures: got %s, want backup", got)
	}
	if n := backup.dials.Load(); n != 0 {
		t.Fatalf("backup probed %d times before switching, want 0", n)
	}
	result, _ := health.urlTest(ctx, true)
	if _, ok := result["proxy"]; !ok || backup.dials.Load() != 1 {
		t.Fatalf("health check after switch should succeed via backup: result=%v backupDials=%d", result, backup.dials.Load())
	}
}

// service-quality #26 R2 验收形态：Basic 主备组四个成员 primary → primary-tcp → backup → backup-tcp，
// 只由 App 健康检查（外层 urltest）驱动。东京 UDP、TCP 全不通，新加坡只丢 UDP：
// 应按顺序逐个判死，每个成员都真测过（不跳过），最后落在 backup-tcp，且只用 6 次失败的健康检查。
func TestFailoverFourMembersProtocolFallbackOrder(t *testing.T) {
	primary := &fakeOutbound{tag: "primary"}        // 东京 hy2
	primaryTCP := &fakeOutbound{tag: "primary-tcp"} // 东京 vless-reality
	backup := &fakeOutbound{tag: "backup"}          // 新加坡 hy2
	backupTCP := &fakeOutbound{tag: "backup-tcp"}   // 新加坡 vless-reality
	members := []adapter.Outbound{primary, primaryTCP, backup, backupTCP}
	for _, m := range members {
		m.(*fakeOutbound).up.Store(true)
	}
	failover := newFailoverGroup(t, 2, members...)
	failover.performUpdateCheck()
	proxy := &URLTest{
		Adapter: outbound.NewAdapter(C.TypeURLTest, "proxy", []string{N.NetworkTCP, N.NetworkUDP}, []string{"primary", "primary-tcp", "backup", "backup-tcp"}),
		group:   failover,
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	health, err := NewURLTestGroup(ctx, &fakeOutboundManager{outbounds: append(append([]adapter.Outbound{}, members...), proxy)},
		log.NewNOPFactory().Logger(), []adapter.Outbound{proxy}, "http://probe.test/generate_204", 0, 0, 0, false)
	if err != nil {
		t.Fatal(err)
	}

	health.CheckOutbounds(true)
	for _, m := range members[1:] {
		if n := m.(*fakeOutbound).dials.Load(); n != 0 {
			t.Fatalf("healthy primary: %s probed %d times, want 0", m.Tag(), n)
		}
	}

	primary.up.Store(false)
	primaryTCP.up.Store(false)
	backup.up.Store(false)

	want := []string{"primary", "primary-tcp", "primary-tcp", "backup", "backup", "backup-tcp"}
	for i, w := range want {
		health.CheckOutbounds(true)
		if got := selectedTag(failover); got != w {
			t.Fatalf("after %d failed health checks: got %s, want %s", i+1, got, w)
		}
	}
	// primary 健康时测过 1 次，之后每个坏成员都恰好测了 2 次才被换掉。
	for m, want := range map[*fakeOutbound]int32{primary: 3, primaryTCP: 2, backup: 2, backupTCP: 0} {
		if n := m.dials.Load(); n != want {
			t.Fatalf("%s probed %d times while failing over, want %d", m.tag, n, want)
		}
	}
	result, _ := health.urlTest(ctx, true)
	if _, ok := result["proxy"]; !ok {
		t.Fatalf("health check should pass via backup-tcp, got %v", result)
	}
	if got := selectedTag(failover); got != "backup-tcp" {
		t.Fatalf("should stay on backup-tcp, got %s", got)
	}
}
