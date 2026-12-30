package hysteria2

// first_response.go —— hy2 住宅出站的 first_response 钩子(service-quality #60,见
// transport/realm/first_response.go)。只给 TCP 流包;窗口关了就不包。

import (
	"net"

	realmtrace "github.com/sagernet/sing-box/transport/realm"
)

type firstResponseConn struct {
	net.Conn
	hook *realmtrace.FirstResponseHook
}

func (c *firstResponseConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.hook.Read(n)
	return n, err
}

// NeedHandshake 转发给 hy2 的流:路由层直接断言 N.EarlyConn,包一层不能把它藏掉,
// 否则「等首包和请求头一起发」的行为会变。
func (c *firstResponseConn) NeedHandshake() bool {
	if early, ok := c.Conn.(interface{ NeedHandshake() bool }); ok {
		return early.NeedHandshake()
	}
	return false
}

// Upstream 让 common.Cast 还能找到底下那条流的可选接口。读不替换(没有 ReaderReplaceable),
// 照样经过上面的 Read。
func (c *firstResponseConn) Upstream() any {
	return c.Conn
}

func (h *Outbound) wrapFirstResponse(conn net.Conn) net.Conn {
	if !h.realm {
		return conn
	}
	hook := realmtrace.NewFirstResponseHook(h.logger, h.Tag())
	if hook == nil {
		return conn
	}
	return &firstResponseConn{Conn: conn, hook: hook}
}
