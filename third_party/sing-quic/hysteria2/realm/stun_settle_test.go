package realm

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/hysteria2/internal/stun"
)

// #76：一个目标丢包时不能把"其余地址族早已到齐"的探测拖到 0.5+2+4s。

type stunServerOpts struct {
	network   string         // "udp4" / "udp6"
	silent    bool           // 收到也不回
	dropFirst int32          // 前 N 个请求不回
	delay     time.Duration  // 回之前等多久
	mapped    netip.AddrPort // 非零则 XOR-MAPPED-ADDRESS 填它，便于区分是谁回的
}

type stunTestServer struct {
	addr netip.AddrPort
	hits atomic.Int32
}

func startSTUNServer(t *testing.T, opts stunServerOpts) *stunTestServer {
	t.Helper()
	listen := "127.0.0.1:0"
	if opts.network == "udp6" {
		listen = "[::1]:0"
	}
	conn, err := net.ListenPacket(opts.network, listen)
	if err != nil {
		t.Skipf("listen %s: %v", opts.network, err)
	}
	t.Cleanup(func() { conn.Close() })
	srv := &stunTestServer{addr: conn.LocalAddr().(*net.UDPAddr).AddrPort()}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			req, err := stun.Decode(buf[:n])
			if err != nil {
				continue
			}
			hit := srv.hits.Add(1)
			if opts.silent || hit <= opts.dropFirst {
				continue
			}
			mapped := from.(*net.UDPAddr).AddrPort()
			if opts.mapped.IsValid() {
				mapped = opts.mapped
			}
			resp := buildBindingSuccess(req.TransactionID, mapped)
			go func(from net.Addr) {
				if opts.delay > 0 {
					time.Sleep(opts.delay)
				}
				_, _ = conn.WriteTo(resp, from)
			}(from)
		}
	}()
	return srv
}

func buildBindingSuccess(tid stun.TransactionID, mapped netip.AddrPort) []byte {
	ip := mapped.Addr().Unmap()
	family, ipLen := byte(0x01), 4
	if ip.Is6() {
		family, ipLen = 0x02, 16
	}
	attrLen := 4 + ipLen
	resp := make([]byte, stun.HeaderSize+4+attrLen)
	binary.BigEndian.PutUint16(resp[0:2], 0x0101)
	binary.BigEndian.PutUint16(resp[2:4], uint16(4+attrLen))
	binary.BigEndian.PutUint32(resp[4:8], 0x2112A442)
	copy(resp[8:20], tid[:])
	attr := resp[20:]
	binary.BigEndian.PutUint16(attr[0:2], 0x0020)
	binary.BigEndian.PutUint16(attr[2:4], uint16(attrLen))
	attr[5] = family
	binary.BigEndian.PutUint16(attr[6:8], mapped.Port()^0x2112)
	xorKey := make([]byte, 16)
	binary.BigEndian.PutUint32(xorKey[0:4], 0x2112A442)
	copy(xorKey[4:], tid[:])
	raw := ip.AsSlice()
	for i := 0; i < ipLen; i++ {
		attr[8+i] = raw[i] ^ xorKey[i]
	}
	return resp
}

// 两轮测试共用的缩短版重试表与等待窗口；还原在 t.Cleanup。
var stunTimingMu sync.Mutex

func shrinkSTUNTiming(t *testing.T, attempts []time.Duration, grace, minWindow time.Duration) {
	t.Helper()
	stunTimingMu.Lock()
	oldA, oldG, oldM := stunAttemptTimeouts, stunSettleGrace, stunMinWindow
	stunAttemptTimeouts, stunSettleGrace, stunMinWindow = attempts, grace, minWindow
	t.Cleanup(func() {
		stunAttemptTimeouts, stunSettleGrace, stunMinWindow = oldA, oldG, oldM
		stunTimingMu.Unlock()
	})
}

// 用生产取值（0.5/2/4s、grace 300ms、最短窗口 500ms），只为拿锁。
func productionSTUNTiming(t *testing.T) {
	t.Helper()
	shrinkSTUNTiming(t, []time.Duration{500 * time.Millisecond, 2 * time.Second, 4 * time.Second}, 300*time.Millisecond, 500*time.Millisecond)
}

func listenClient(t *testing.T, network string) net.PacketConn {
	t.Helper()
	listen := "127.0.0.1:0"
	if network == "udp6" {
		listen = "[::]:0"
	}
	if network == "udp" {
		listen = ":0"
	}
	conn, err := net.ListenPacket(network, listen)
	if err != nil {
		t.Skipf("listen %s: %v", network, err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func mustAP(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

// 生产形状：同一地址族里 Google 秒回、小米一直不回。原来等满三轮 6.5s，
// 现在等满最短窗口（首次发出起 500ms）就返回，不重发。
func TestDiscoverSilentSameFamilyServerDoesNotStall(t *testing.T) {
	productionSTUNTiming(t)
	fast := startSTUNServer(t, stunServerOpts{network: "udp4"})
	silent := startSTUNServer(t, stunServerOpts{network: "udp4", silent: true})
	conn := listenClient(t, "udp4")

	start := time.Now()
	addrs, err := Discover(context.Background(), conn, []netip.AddrPort{fast.addr, silent.addr})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(addrs) != 1 {
		t.Fatalf("addrs = %v, want 1", addrs)
	}
	if elapsed < 450*time.Millisecond || elapsed > 700*time.Millisecond {
		t.Fatalf("took %v; want ≈ stunMinWindow (500ms): not shorter, and a silent server of an already-answered family must not stall discovery", elapsed)
	}
	if got := silent.hits.Load(); got != 1 {
		t.Fatalf("silent server got %d requests, want 1 (no retransmit once settled)", got)
	}
}

// 到齐后的 grace 窗口里到的其余应答照收：第二个映射地址（对称 NAT 时与第一个不同）不丢。
func TestDiscoverCollectsLateAnswerWithinGrace(t *testing.T) {
	productionSTUNTiming(t)
	fast := startSTUNServer(t, stunServerOpts{network: "udp4", mapped: mustAP("198.51.100.1:1111")})
	late := startSTUNServer(t, stunServerOpts{network: "udp4", delay: 80 * time.Millisecond, mapped: mustAP("198.51.100.2:2222")})
	conn := listenClient(t, "udp4")

	addrs, err := Discover(context.Background(), conn, []netip.AddrPort{fast.addr, late.addr})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(addrs) != 2 {
		t.Fatalf("addrs = %v, want both mapped addresses", addrs)
	}
}

// 内核 #76 评审：Google 20ms 就回，小米北京的第二个映射 400ms 才到（美国/欧洲节点
// 往返 250ms 加抖动）。窗口不能在「到齐 + 300ms」≈320ms 就关，要等满首次发出起 500ms。
func TestDiscoverCollectsSecondMappingAt400ms(t *testing.T) {
	productionSTUNTiming(t)
	fast := startSTUNServer(t, stunServerOpts{network: "udp4", mapped: mustAP("198.51.100.1:1111")})
	slow := startSTUNServer(t, stunServerOpts{network: "udp4", delay: 400 * time.Millisecond, mapped: mustAP("198.51.100.2:2222")})
	silent := startSTUNServer(t, stunServerOpts{network: "udp4", silent: true})
	conn := listenClient(t, "udp4")

	start := time.Now()
	addrs, err := Discover(context.Background(), conn, []netip.AddrPort{fast.addr, slow.addr, silent.addr})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(addrs) != 2 {
		t.Fatalf("addrs = %v, want both mappings (the 400ms one must not be dropped)", addrs)
	}
	if elapsed > 700*time.Millisecond {
		t.Fatalf("took %v; want ≈ 500ms", elapsed)
	}
	if got := silent.hits.Load(); got != 1 {
		t.Fatalf("silent server got %d requests, want 1", got)
	}
}

// 第一轮末尾才到齐（450ms）：截止时间延到「到齐 + 300ms」，600ms 才到的第二个映射照收，
// 不为此重发。
func TestDiscoverLateSettleExtendsPastFirstRound(t *testing.T) {
	productionSTUNTiming(t)
	first := startSTUNServer(t, stunServerOpts{network: "udp4", delay: 450 * time.Millisecond, mapped: mustAP("198.51.100.1:1111")})
	second := startSTUNServer(t, stunServerOpts{network: "udp4", delay: 600 * time.Millisecond, mapped: mustAP("198.51.100.2:2222")})
	conn := listenClient(t, "udp4")

	addrs, err := Discover(context.Background(), conn, []netip.AddrPort{first.addr, second.addr})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(addrs) != 2 {
		t.Fatalf("addrs = %v, want both mappings", addrs)
	}
	if got := second.hits.Load(); got != 1 {
		t.Fatalf("second server got %d requests, want 1 (settled: no retransmit)", got)
	}
}

// 关键：v4 已到、v6 一个都没到 → 不能提前返回，v6 仍按原节奏重发（不丢 v6 候选）。
func TestDiscoverKeepsRetryingUnansweredFamily(t *testing.T) {
	shrinkSTUNTiming(t, []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond}, 50*time.Millisecond, 100*time.Millisecond)
	v4 := startSTUNServer(t, stunServerOpts{network: "udp4"})
	// v6 前两次丢包、第三次才回：必须等到它。
	v6 := startSTUNServer(t, stunServerOpts{network: "udp6", dropFirst: 2})
	conn := listenClient(t, "udp")

	addrs, err := Discover(context.Background(), conn, []netip.AddrPort{v4.addr, v6.addr})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	var have4, have6 bool
	for _, a := range addrs {
		if a.Addr().Unmap().Is4() {
			have4 = true
		} else {
			have6 = true
		}
	}
	if !have4 || !have6 {
		t.Fatalf("addrs = %v, want both a v4 and a v6 mapped address", addrs)
	}
	if got := v6.hits.Load(); got != 3 {
		t.Fatalf("v6 server got %d requests, want 3 (retransmit until the family answers)", got)
	}
}

// v6 一直不回、v4 已到：行为与改前一致，三轮等满后带着 v4 返回。
func TestDiscoverUnansweredFamilyStillUsesFullBackoff(t *testing.T) {
	shrinkSTUNTiming(t, []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond}, 50*time.Millisecond, 100*time.Millisecond)
	v4 := startSTUNServer(t, stunServerOpts{network: "udp4"})
	v6 := startSTUNServer(t, stunServerOpts{network: "udp6", silent: true})
	conn := listenClient(t, "udp")

	start := time.Now()
	addrs, err := Discover(context.Background(), conn, []netip.AddrPort{v4.addr, v6.addr})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(addrs) != 1 || !addrs[0].Addr().Unmap().Is4() {
		t.Fatalf("addrs = %v, want the v4 mapping only", addrs)
	}
	if elapsed < 650*time.Millisecond {
		t.Fatalf("took %v; an unanswered family must still get all three rounds", elapsed)
	}
	if got := v6.hits.Load(); got != 3 {
		t.Fatalf("v6 server got %d requests, want 3", got)
	}
}

// 第一轮全丢、第二轮回：到齐后不再进第三轮。
func TestDiscoverSettlesInSecondRound(t *testing.T) {
	shrinkSTUNTiming(t, []time.Duration{100 * time.Millisecond, 300 * time.Millisecond, 2 * time.Second}, 50*time.Millisecond, 100*time.Millisecond)
	lossy := startSTUNServer(t, stunServerOpts{network: "udp4", dropFirst: 1})
	silent := startSTUNServer(t, stunServerOpts{network: "udp4", silent: true})
	conn := listenClient(t, "udp4")

	start := time.Now()
	addrs, err := Discover(context.Background(), conn, []netip.AddrPort{lossy.addr, silent.addr})
	elapsed := time.Since(start)
	if err != nil || len(addrs) != 1 {
		t.Fatalf("Discover = %v, %v", addrs, err)
	}
	if elapsed > 300*time.Millisecond {
		t.Fatalf("took %v; want ≈ first round + grace", elapsed)
	}
	if got := silent.hits.Load(); got != 2 {
		t.Fatalf("silent server got %d requests, want 2 (no third round)", got)
	}
}

// 节点生产走的是 DiscoverDemuxed（STUN 应答经 PunchPacketConn 分流过来）：同样不被丢包目标拖住，
// v6 未到齐时同样继续重发。
func TestDiscoverDemuxedSettlesAndKeepsUnansweredFamily(t *testing.T) {
	shrinkSTUNTiming(t, []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond}, 50*time.Millisecond, 100*time.Millisecond)
	fast4 := startSTUNServer(t, stunServerOpts{network: "udp4"})
	silent4 := startSTUNServer(t, stunServerOpts{network: "udp4", silent: true})
	lossy6 := startSTUNServer(t, stunServerOpts{network: "udp6", dropFirst: 1})
	pc := NewPunchPacketConn(listenClient(t, "udp"), 16)
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()

	start := time.Now()
	addrs, err := DiscoverDemuxed(context.Background(), pc, []netip.AddrPort{fast4.addr, silent4.addr, lossy6.addr})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("DiscoverDemuxed: %v", err)
	}
	if len(addrs) != 2 {
		t.Fatalf("addrs = %v, want one v4 and one v6 mapping", addrs)
	}
	// 第一轮 100ms 后重发，v6 第二次回 → 到齐 → 再等 50ms：≈150ms；绝不进第三轮。
	if elapsed > 280*time.Millisecond {
		t.Fatalf("took %v; want ≈ first round + grace", elapsed)
	}
	if got := silent4.hits.Load(); got != 2 {
		t.Fatalf("silent v4 server got %d requests, want 2", got)
	}
}
