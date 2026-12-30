package hysteria2

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/hysteria2/realm"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
)

// issue #16 KR1 全路径复现:真实 hy2 Service(节点)+ 真实 Client.realmDialRelay(客户端),
// Salamander,两台带延迟的中继。节点按生产行为在服务端 socket 上每 500ms 向两台中继报到,
// 持续 relayJoinWindow;中继配对后把节点后续的报到包当数据转发给客户端(12-07 中继日志
// 落选那台 pkt_ab=1 / 20B 即此)。
//
// KR1_FULL=1 才跑。

type testTLSConf struct {
	cfg     *tls.Config
	timeout time.Duration
}

func (c *testTLSConf) ServerName() string                      { return c.cfg.ServerName }
func (c *testTLSConf) SetServerName(s string)                  { c.cfg.ServerName = s }
func (c *testTLSConf) NextProtos() []string                    { return c.cfg.NextProtos }
func (c *testTLSConf) SetNextProtos(p []string)                { c.cfg.NextProtos = p }
func (c *testTLSConf) HandshakeTimeout() time.Duration         { return c.timeout }
func (c *testTLSConf) SetHandshakeTimeout(t time.Duration)     { c.timeout = t }
func (c *testTLSConf) STDConfig() (*aTLS.STDConfig, error)     { return c.cfg, nil }
func (c *testTLSConf) Client(conn net.Conn) (aTLS.Conn, error) { return tls.Client(conn, c.cfg), nil }
func (c *testTLSConf) Server(conn net.Conn) (aTLS.Conn, error) { return tls.Server(conn, c.cfg), nil }
func (c *testTLSConf) Clone() aTLS.Config {
	return &testTLSConf{cfg: c.cfg.Clone(), timeout: c.timeout}
}
func (c *testTLSConf) Start() error { return nil }
func (c *testTLSConf) Close() error { return nil }

type nopHandler struct{}

func (nopHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	_ = conn.Close()
}

func (nopHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	_ = conn.Close()
}

// delayRelay:按 nonce 配对,原样回 ack,双向转发(含配对后的报到包),每跳加 oneWay 延迟。
type delayRelay struct {
	conn          net.PacketConn
	oneWay        time.Duration
	forwardJoins  bool
	dropUpAfter   int // >0:客户端→节点只放过前 N 个数据包(模拟中间设备掐流)
	mu            sync.Mutex
	waiting       map[[16]byte]netip.AddrPort
	routes        map[netip.AddrPort]netip.AddrPort
	first         map[netip.AddrPort]bool
	abPkts, baPkt int
	abB, baB      int
}

// dropUpAfter 要在 serve 启动前设好(之后再写会和 serve 竞争)。
func startDelayRelay(t *testing.T, oneWay time.Duration, forwardJoins bool, dropUpAfter int) *delayRelay {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &delayRelay{conn: conn, oneWay: oneWay, forwardJoins: forwardJoins, waiting: map[[16]byte]netip.AddrPort{}, routes: map[netip.AddrPort]netip.AddrPort{}, first: map[netip.AddrPort]bool{}, dropUpAfter: dropUpAfter}
	go r.serve()
	t.Cleanup(func() { _ = conn.Close() })
	return r
}

func (r *delayRelay) addr() netip.AddrPort { return r.conn.LocalAddr().(*net.UDPAddr).AddrPort() }

func (r *delayRelay) send(p []byte, to netip.AddrPort) {
	b := append([]byte(nil), p...)
	time.AfterFunc(r.oneWay, func() { _, _ = r.conn.WriteTo(b, net.UDPAddrFromAddrPort(to)) })
}

func (r *delayRelay) serve() {
	buf := make([]byte, 4096)
	for {
		n, from, err := r.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		src := from.(*net.UDPAddr).AddrPort()
		p := buf[:n]
		isJoin := n == 20 && string(p[:4]) == "OTRL"
		r.mu.Lock()
		if peer, ok := r.routes[src]; ok {
			if !isJoin || r.forwardJoins {
				if r.first[src] { // 先到者 = 节点
					r.abPkts++
					r.abB += n
				} else {
					if r.dropUpAfter > 0 && r.baPkt >= r.dropUpAfter {
						r.mu.Unlock()
						continue
					}
					r.baPkt++
					r.baB += n
				}
				r.send(p, peer)
			}
			r.mu.Unlock()
			continue
		}
		if !isJoin {
			r.mu.Unlock()
			continue
		}
		var nonce [16]byte
		copy(nonce[:], p[4:])
		if other, ok := r.waiting[nonce]; ok && other != src {
			delete(r.waiting, nonce)
			r.routes[other], r.routes[src] = src, other
			r.first[other] = true
			r.send(p, other)
			r.send(p, src)
		} else {
			r.waiting[nonce] = src
		}
		r.mu.Unlock()
	}
}

func (r *delayRelay) stats() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return "node→client " + itoa(r.abPkts) + " pkts/" + itoa(r.abB) + " B, client→node " + itoa(r.baPkt) + " pkts/" + itoa(r.baB) + " B"
}

func itoa(i int) string { return M.ParseSocksaddrHostPort("", uint16(i)).String()[1:] }

type fullPathCase struct {
	forwardJoins bool
	dropUpAfter  int
	serverObfs   string
	timeout      time.Duration
	wantFail     bool
	// check:握手结束后检查客户端状态(KR2 中继失败记账)。
	check func(t *testing.T, client *Client, relays []netip.AddrPort)
}

type captureLogger struct {
	logger.Logger
	mu    sync.Mutex
	lines []string
}

func (l *captureLogger) add(args ...any) {
	l.mu.Lock()
	l.lines = append(l.lines, fmt.Sprint(args...))
	l.mu.Unlock()
}
func (l *captureLogger) Warn(args ...any)  { l.add(args...) }
func (l *captureLogger) Debug(args ...any) { l.add(args...) }

func (l *captureLogger) traceLine() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range l.lines {
		if strings.Contains(line, "handshake trace") {
			return line
		}
	}
	return ""
}

func runFullPath(t *testing.T, forwardJoins bool) {
	runFullPathCase(t, fullPathCase{forwardJoins: forwardJoins})
}

func runFullPathCase(t *testing.T, tc fullPathCase) string {
	forwardJoins := tc.forwardJoins
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	const pw, obfs = "user-pw", "obfs-pw"
	serverObfs := obfs
	if tc.serverObfs != "" {
		serverObfs = tc.serverObfs
	}

	serverTLS := testTLSConfig(t)
	serverTLS.NextProtos = []string{"h3"}
	service, err := NewService[int](ServiceOptions{
		Context:            ctx,
		Logger:             logger.NOP(),
		SalamanderPassword: serverObfs,
		TLSConfig:          &testTLSConf{cfg: serverTLS},
		Handler:            nopHandler{},
		UDPTimeout:         time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	service.UpdateUsers([]int{1}, []string{pw})
	serverUDP, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Start(serverUDP); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close() })

	relays := []*delayRelay{startDelayRelay(t, 125*time.Millisecond, forwardJoins, tc.dropUpAfter), startDelayRelay(t, 125*time.Millisecond, forwardJoins, tc.dropUpAfter)}
	relayAddrs := []netip.AddrPort{relays[0].addr(), relays[1].addr()}
	nonce := [16]byte{0xcf, 0xb3, 0x40, 0xc4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	// 节点:服务端 socket 上持续报到(同 realm.joinRelays)。
	join := append([]byte("OTRL"), nonce[:]...)
	joinCtx, joinCancel := context.WithTimeout(ctx, 25*time.Second)
	defer joinCancel()
	go func() {
		tk := time.NewTicker(500 * time.Millisecond)
		defer tk.Stop()
		for {
			for _, a := range relayAddrs {
				_, _ = serverUDP.WriteTo(join, net.UDPAddrFromAddrPort(a))
			}
			select {
			case <-tk.C:
			case <-joinCtx.Done():
				return
			}
		}
	}()
	time.Sleep(100 * time.Millisecond)

	capture := &captureLogger{Logger: logger.NOP()}
	clientCtx, clientCancel := context.WithCancel(ctx)
	defer clientCancel()
	client, err := NewClient(ClientOptions{
		Context:            clientCtx,
		Dialer:             N.SystemDialer,
		Logger:             capture,
		SendBPS:            10 << 20,
		ReceiveBPS:         10 << 20,
		SalamanderPassword: obfs,
		Password:           pw,
		TLSConfig:          &testTLSConf{cfg: &tls.Config{InsecureSkipVerify: true, ServerName: "iptv.local", NextProtos: []string{"h3"}}, timeout: tc.timeout},
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	conn, joined, err := client.realmDialRelay(ctx, &realm.ConnectResponse{Relay: relayAddrs, PunchMetadata: realm.PunchMetadata{Nonce: nonce}}, relayAddrs, dialObserver{})
	elapsed := time.Since(start).Truncate(time.Millisecond)
	time.Sleep(300 * time.Millisecond)
	for i, r := range relays {
		t.Logf("forwardJoins=%v relay[%d] %s", forwardJoins, i, r.stats())
	}
	line := capture.traceLine()
	t.Logf("trace: %s", line)
	if !joined {
		t.Fatalf("relay not joined after %v: %v", elapsed, err)
	}
	if line == "" {
		t.Fatalf("no handshake trace line logged")
	}
	if tc.check != nil {
		tc.check(t, client, relayAddrs)
	}
	if tc.wantFail {
		if err == nil {
			t.Fatalf("handshake succeeded, want failure")
		}
		return line
	}
	if err != nil {
		t.Fatalf("forwardJoins=%v handshake failed after %v: %v", forwardJoins, elapsed, err)
	}
	t.Logf("forwardJoins=%v handshake via relay OK in %v", forwardJoins, elapsed)
	_ = conn.quicConn.CloseWithError(0, "")
	return line
}

func TestRelayFullPath(t *testing.T) {
	if os.Getenv("KR1_FULL") == "" {
		t.Skip("set KR1_FULL=1")
	}
	t.Run("joins-swallowed", func(t *testing.T) { runFullPath(t, false) })
	t.Run("joins-forwarded", func(t *testing.T) { runFullPath(t, true) })
}

// TestRelayHandshakeTrace 验证握手诊断行能区分几种失败形态(不依赖 KR1_FULL,常规跑)。
func TestRelayHandshakeTrace(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		line := runFullPathCase(t, fullPathCase{})
		for _, want := range []string{"result=ok", "path=relay", "recv{", "handshake="} {
			if !strings.Contains(line, want) {
				t.Errorf("trace line missing %q: %s", want, line)
			}
		}
	})
	t.Run("middlebox-drops-upstream-after-4", func(t *testing.T) {
		line := runFullPathCase(t, fullPathCase{dropUpAfter: 4, timeout: 3 * time.Second, wantFail: true})
		// 客户端侧应看到自己一直在发(>4),而中继只放过了 4 个。
		if !strings.Contains(line, "result=fail(") || strings.Contains(line, "sock tx=4/") {
			t.Errorf("unexpected trace: %s", line)
		}
	})
	t.Run("no-response", func(t *testing.T) {
		// 节点混淆密码不同 → 解不开客户端的包、不回包:客户端一直发、QUIC 层什么都没收到。
		line := runFullPathCase(t, fullPathCase{serverObfs: "other", timeout: 3 * time.Second, wantFail: true})
		if !strings.Contains(line, "recv{}") || strings.Contains(line, "sock tx=4/") {
			t.Errorf("unexpected trace: %s", line)
		}
	})
}

// TestRelayHandshakeFailureAvoidsRelay:中继上握手失败后(KR2),这台中继被避开、进入中继偏好期;
// 握手成功时两台都可用、不进偏好期。
func TestRelayHandshakeFailureAvoidsRelay(t *testing.T) {
	t.Run("fail", func(t *testing.T) {
		runFullPathCase(t, fullPathCase{serverObfs: "other", timeout: 2 * time.Second, wantFail: true,
			check: func(t *testing.T, client *Client, relays []netip.AddrPort) {
				if usable := client.relayFallback.usableRelays(time.Now(), relays); len(usable) != 1 {
					t.Errorf("usable relays after a relay handshake failure = %v, want exactly the other one", usable)
				}
				if _, prefer := client.relayFallback.preferRelay(time.Now()); !prefer {
					t.Error("not preferring relay after a relay handshake failure; the next dial would punch again")
				}
				client.ForgetRelayFailures()
				if usable := client.relayFallback.usableRelays(time.Now(), relays); len(usable) != 2 {
					t.Errorf("usable relays after ForgetRelayFailures = %v, want both", usable)
				}
			}})
	})
	t.Run("ok", func(t *testing.T) {
		runFullPathCase(t, fullPathCase{
			check: func(t *testing.T, client *Client, relays []netip.AddrPort) {
				if usable := client.relayFallback.usableRelays(time.Now(), relays); len(usable) != 2 {
					t.Errorf("usable relays after a relay handshake success = %v, want both", usable)
				}
				if _, prefer := client.relayFallback.preferRelay(time.Now()); prefer {
					t.Error("preferring relay after a successful relay handshake")
				}
			}})
	})
}
