package hysteria2

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic/hysteria"
)

// issue #16 KR1 指纹:中继记录"客户端→节点 4 包 × 1288 B 后静默"。
// 在 15s 握手超时内,按不同的"下行丢包"条件数客户端发出的数据报个数与大小。
// 下行过滤器 dropDown(size) 返回 true 表示节点→客户端这一包在路上丢了。

type tapConn struct {
	net.PacketConn
	mu    sync.Mutex
	start time.Time
	log   []string
	sizes []int
}

func (c *tapConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	c.sizes = append(c.sizes, len(p))
	c.log = append(c.log, time.Since(c.start).Truncate(time.Millisecond).String()+":"+strconv.Itoa(len(p)))
	c.mu.Unlock()
	return c.PacketConn.WriteTo(p, addr)
}

// lossyProxy 在客户端与服务端之间转发,下行按 dropDown 丢包。
var (
	downBytesMu       sync.Mutex
	downBytesByServer = map[string]*int{}
	upLogMu           sync.Mutex
	upLogs            = map[string]*[]int{}
)

func lossyProxy(t *testing.T, server net.Addr, dropDown func(int) bool, dropIdx func(int) bool) (net.Addr, *int) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	up, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close(); _ = up.Close() })
	var client net.Addr
	var upLog []int
	var mu sync.Mutex
	upLogMu.Lock()
	upLogs[t.Name()+server.String()] = &upLog
	upLogMu.Unlock()
	down := new(int)
	_ = down
	db := new(int)
	downBytesMu.Lock()
	downBytesByServer[server.String()] = db
	downBytesMu.Unlock()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			mu.Lock()
			client = from
			upLog = append(upLog, n)
			mu.Unlock()
			b := append([]byte(nil), buf[:n]...)
			time.AfterFunc(125*time.Millisecond, func() { _, _ = up.WriteTo(b, server) })
		}
	}()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, _, err := up.ReadFrom(buf)
			if err != nil {
				return
			}
			mu.Lock()
			*down++
			*db += n
			c := client
			mu.Unlock()
			idx := *down
			if c == nil || dropDown(n) || (dropIdx != nil && dropIdx(idx)) {
				continue
			}
			b := append([]byte(nil), buf[:n]...)
			time.AfterFunc(125*time.Millisecond, func() { _, _ = pc.WriteTo(b, c) })
		}
	}()
	return pc.LocalAddr(), down
}

func runFingerprint(t *testing.T, name string, dropDown func(int) bool, dropIdx func(int) bool) {
	verifyBlock := name == "verify-blocks"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pw := []byte("pw")
	serverUDP, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverUDP.Close() })
	srvCfg := &quic.Config{}
	listener, err := quic.Listen(NewSalamanderConn(serverUDP, pw), testTLSConfig(t), srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			if _, e := listener.Accept(ctx); e != nil {
				return
			}
		}
	}()
	proxy, down := lossyProxy(t, serverUDP.LocalAddr(), dropDown, dropIdx)
	raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tap := &tapConn{PacketConn: raw, start: time.Now()}
	var clientConn net.PacketConn = tap
	if os.Getenv("KR1_RAW") != "" {
		clientConn = raw
	}
	cliCfg := &quic.Config{
		InitialStreamReceiveWindow:     hysteria.DefaultStreamReceiveWindow,
		MaxStreamReceiveWindow:         hysteria.DefaultStreamReceiveWindow,
		InitialConnectionReceiveWindow: hysteria.DefaultConnReceiveWindow,
		MaxConnectionReceiveWindow:     hysteria.DefaultConnReceiveWindow,
		MaxIdleTimeout:                 hysteria.DefaultMaxIdleTimeout,
		KeepAlivePeriod:                hysteria.DefaultKeepAlivePeriod,
		EnableDatagrams:                true,
	}
	hs, hsCancel := context.WithTimeout(ctx, defaultHandshakeTimeout)
	defer hsCancel()
	conn, err := quic.DialEarly(hs, NewSalamanderConn(clientConn, pw), proxy, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"test"}, VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error {
		if verifyBlock {
			time.Sleep(30 * time.Second) // 模拟系统验证器联网补链/查吊销卡住
		}
		return nil
	}}, cliCfg)
	if err == nil {
		select {
		case <-conn.HandshakeComplete():
		case <-hs.Done():
			err = hs.Err()
		}
		_ = conn.CloseWithError(0, "")
	}
	time.Sleep(200 * time.Millisecond)
	tap.mu.Lock()
	downBytesMu.Lock()
	downBytes := downBytesByServer[serverUDP.LocalAddr().String()]
	downBytesMu.Unlock()
	upLogMu.Lock()
	up := *upLogs[t.Name()+serverUDP.LocalAddr().String()]
	upLogMu.Unlock()
	t.Logf("[%s] raw=%v err=%v client→node(proxy) %d pkts %v (sum %d); node→client sent %d pkts %d B", name, os.Getenv("KR1_RAW") != "", err, len(up), up, sum(up), *down, *downBytes)
	tap.mu.Unlock()
}

func TestRelayFingerprint(t *testing.T) {
	if os.Getenv("KR1_FP") == "" {
		t.Skip("set KR1_FP=1 (takes ~1 min)")
	}
	var wg sync.WaitGroup
	cases := []struct {
		name string
		drop func(int) bool
		idx  func(int) bool
	}{
		{"all-down-ok", func(int) bool { return false }, nil},
		{"verify-blocks", func(int) bool { return false }, nil},
		{"all-down-lost", func(int) bool { return true }, nil},
		{"down>=1200-lost", func(n int) bool { return n >= 1200 }, nil},
		{"only-1st-down-ok", func(int) bool { return false }, func(i int) bool { return i != 1 }},
		{"only-first-2-down-ok", func(int) bool { return false }, func(i int) bool { return i > 2 }},
	}
	for _, c := range cases {
		wg.Add(1)
		go func() { defer wg.Done(); runFingerprint(t, c.name, c.drop, c.idx) }()
	}
	wg.Wait()
}

func sum(xs []int) (s int) {
	for _, x := range xs {
		s += x
	}
	return
}
