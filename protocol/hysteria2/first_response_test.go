package hysteria2

import (
	"net"
	"testing"

	realmtrace "github.com/sagernet/sing-box/transport/realm"
	"github.com/sagernet/sing/common"
	N "github.com/sagernet/sing/common/network"
)

type earlyPipe struct {
	net.Conn
	need bool
}

func (c *earlyPipe) NeedHandshake() bool { return c.need }

// 包装层不能藏掉 hy2 流的 NeedHandshake(路由层直接断言 N.EarlyConn),Cast 也要能穿透。
func TestFirstResponseConnKeepsEarlyConn(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	inner := &earlyPipe{Conn: a, need: true}
	wrapped := &firstResponseConn{Conn: inner}
	if !N.NeedHandshakeForWrite(wrapped) {
		t.Fatal("NeedHandshake hidden by the wrapper")
	}
	if got, ok := common.Cast[*earlyPipe](wrapped); !ok || got != inner {
		t.Fatal("Cast does not reach the inner conn")
	}
}

// 读到数据时触发钩子(钩子为 nil 时照常读)。
func TestFirstResponseConnReadFiresHook(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	wrapped := &firstResponseConn{Conn: a, hook: (*realmtrace.FirstResponseHook)(nil)}
	go func() { _, _ = b.Write([]byte("hi")) }()
	buf := make([]byte, 4)
	n, err := wrapped.Read(buf)
	if err != nil || n != 2 {
		t.Fatalf("read = %d, %v", n, err)
	}
}
