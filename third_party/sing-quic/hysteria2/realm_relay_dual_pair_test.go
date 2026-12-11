package hysteria2

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic/hysteria2/realm"
)

// issue #16 KR1 复现:节点向会合面下发的两台中继同时报到,客户端也向两台同时报到,
// 同一个 nonce 在两台中继上都配对成功(12-07 中继日志 cfb340c4 两台同一毫秒 paired)。
// 这里验证:客户端选中一台后,QUIC 握手能否在这台上走完。

type dualFakeRelay struct {
	conn    net.PacketConn
	mu      sync.Mutex
	waiting map[[16]byte]netip.AddrPort
	routes  map[netip.AddrPort]netip.AddrPort
	ab, ba  int // 配对后转发的包数:先到者→后到者 / 反向
	first   map[netip.AddrPort]bool
}

func startDualFakeRelay(t *testing.T) *dualFakeRelay {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &dualFakeRelay{conn: conn, waiting: map[[16]byte]netip.AddrPort{}, routes: map[netip.AddrPort]netip.AddrPort{}, first: map[netip.AddrPort]bool{}}
	go r.serve()
	t.Cleanup(func() { _ = conn.Close() })
	return r
}

func (r *dualFakeRelay) addr() netip.AddrPort { return r.conn.LocalAddr().(*net.UDPAddr).AddrPort() }

func (r *dualFakeRelay) serve() {
	buf := make([]byte, 2048)
	for {
		n, from, err := r.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		src := from.(*net.UDPAddr).AddrPort()
		payload := append([]byte(nil), buf[:n]...)
		r.mu.Lock()
		isJoin := n == 20 && string(payload[:4]) == "OTRL"
		if peer, ok := r.routes[src]; ok {
			if !isJoin { // 已配对:重复 join 幂等吞掉,其余原样转发
				if r.first[src] {
					r.ab++
				} else {
					r.ba++
				}
				_, _ = r.conn.WriteTo(payload, net.UDPAddrFromAddrPort(peer))
			}
			r.mu.Unlock()
			continue
		}
		if !isJoin {
			r.mu.Unlock()
			continue
		}
		var nonce [16]byte
		copy(nonce[:], payload[4:])
		if other, ok := r.waiting[nonce]; ok && other != src {
			delete(r.waiting, nonce)
			r.routes[other], r.routes[src] = src, other
			r.first[other] = true
			_, _ = r.conn.WriteTo(payload, net.UDPAddrFromAddrPort(other))
			_, _ = r.conn.WriteTo(payload, net.UDPAddrFromAddrPort(src))
		} else {
			r.waiting[nonce] = src
		}
		r.mu.Unlock()
	}
}

func (r *dualFakeRelay) counts() (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ab, r.ba
}

func TestRelayDualPairHandshake(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	relays := []*dualFakeRelay{startDualFakeRelay(t), startDualFakeRelay(t)}
	relayAddrs := []netip.AddrPort{relays[0].addr(), relays[1].addr()}
	nonce := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	// 节点:QUIC 服务端监听的那只 socket 先向两台中继持续报到(同 realm.joinRelays)。
	serverUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverUDP.Close() })
	join := append([]byte("OTRL"), nonce[:]...)
	go func() {
		tk := time.NewTicker(500 * time.Millisecond)
		defer tk.Stop()
		for ctx.Err() == nil {
			for _, a := range relayAddrs {
				_, _ = serverUDP.WriteTo(join, net.UDPAddrFromAddrPort(a))
			}
			<-tk.C
		}
	}()
	time.Sleep(50 * time.Millisecond)
	listener, err := quic.Listen(serverUDP, testTLSConfig(t), &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			c, acceptErr := listener.Accept(ctx)
			if acceptErr != nil {
				return
			}
			_ = c
		}
	}()

	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientUDP.Close() })
	winner, err := realm.RaceRelayJoin(ctx, clientUDP, relayAddrs, nonce)
	if err != nil {
		t.Fatalf("RaceRelayJoin: %v", err)
	}
	hsCtx, hsCancel := context.WithTimeout(ctx, 5*time.Second)
	defer hsCancel()
	conn, err := quic.Dial(hsCtx, clientUDP, net.UDPAddrFromAddrPort(winner), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"test"}}, &quic.Config{})
	for i, r := range relays {
		ab, ba := r.counts()
		t.Logf("relay[%d] %v winner=%v  node→client(ab)=%d client→node(ba)=%d", i, r.addr(), r.addr() == winner, ab, ba)
	}
	if err != nil {
		t.Fatalf("handshake via relay %v failed: %v", winner, err)
	}
	_ = conn.CloseWithError(0, "")
}
