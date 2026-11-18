package hysteria2

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func TestAuthErrorTextUnchanged(t *testing.T) {
	// Windows 客户端 health.rs AUTH_FAIL_MARKER 依赖这句原文。
	err := error(&AuthError{StatusCode: 404})
	if got := err.Error(); got != "authentication failed, status code: 404" {
		t.Fatalf("text changed: %q", got)
	}
	if !isAuthError(errors.Join(errors.New("x"), err)) {
		t.Fatal("wrapped AuthError not recognized")
	}
}

func TestOfferCooldownBackoff(t *testing.T) {
	var s offerCooldown
	now := time.Unix(0, 0)
	auth := &AuthError{StatusCode: 404}
	want := []time.Duration{2, 4, 8, 16, 32, 64, 128, 256, 300, 300}
	for i, w := range want {
		if got := s.failed(now, auth); got != w*time.Second {
			t.Fatalf("auth step %d: got %v want %v", i, got, w*time.Second)
		}
	}
	if s.active(now.Add(299*time.Second)) != auth || s.active(now.Add(300*time.Second)) != nil {
		t.Fatal("active window wrong")
	}
	// 类别切换从该类起点重新计。
	netErr := errors.New("realm punch: timeout")
	if got := s.failed(now, netErr); got != time.Second {
		t.Fatalf("switch to dial failure: got %v", got)
	}
	for range 10 {
		s.failed(now, netErr)
	}
	if got := s.failed(now, netErr); got != 30*time.Second {
		t.Fatalf("dial failure cap: got %v", got)
	}
	s.reset()
	if s.active(now) != nil {
		t.Fatal("reset did not clear")
	}
}

type countingDialer struct {
	calls atomic.Int32
	err   error
}

func (d *countingDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	d.calls.Add(1)
	return nil, d.err
}

func (d *countingDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	d.calls.Add(1)
	return nil, d.err
}

func TestOfferSkipsDialDuringCooldown(t *testing.T) {
	dialErr := errors.New("dial boom")
	dialer := &countingDialer{err: dialErr}
	c := &Client{ctx: context.Background(), dialer: dialer, serverAddr: M.ParseSocksaddr("127.0.0.1:1")}
	for range 5 {
		if _, err := c.offer(context.Background()); err != dialErr {
			t.Fatalf("want original error, got %v", err)
		}
	}
	if n := dialer.calls.Load(); n != 1 {
		t.Fatalf("dialed %d times during cooldown, want 1", n)
	}
	// 网络切换清冷却,下一次立即重拨。
	c.ResetConnection(errors.New("network changed"))
	_, _ = c.offer(context.Background())
	if n := dialer.calls.Load(); n != 2 {
		t.Fatalf("after reset dialed %d times, want 2", n)
	}
}

// 网络切换不能把客户端标成已关闭，否则空闲重连、中继期直连探测都会永久停掉。
func TestResetConnectionKeepsClientOpen(t *testing.T) {
	c := &Client{ctx: context.Background()}
	c.ResetConnection(errors.New("network changed"))
	if c.closed.Load() {
		t.Fatal("ResetConnection marked client closed")
	}
	_ = c.CloseWithError(errors.New("closed"))
	if !c.closed.Load() {
		t.Fatal("CloseWithError did not mark client closed")
	}
}
