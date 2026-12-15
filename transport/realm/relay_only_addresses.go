package realm

import (
	"errors"
	"net/http"
	"net/netip"
	"sync"
	"time"

	squic "github.com/sagernet/sing-quic/hysteria2/realm"
)

// service-quality #27:直接走中继时不再往 /connect 里塞占位地址。
//
// 1.3.29 起(62e1f32)TCP 系协议和 TUIC 连败后会直接走中继(dialRelayOnly)。原先为了过会合面
// "至少一个地址"的校验,填的是本地 socket 的未指定地址 [::]:临时端口,节点把它当真去打洞、
// 空等 10 秒,还占着会合面名额。现在先发空地址;会合面还没放开(回 400)就退回占位地址,
// 并记住这台会合面一段时间,免得每次拨号都多发一次被拒的请求。

// placeholderMemory:会合面拒绝空地址后,这么久内直接用占位地址。到期再试一次空地址,
// 会合面升级后不用重启内核也能用上。
const placeholderMemory = time.Hour

var placeholderServers sync.Map // serverURL → time.Time(最近一次被拒的时刻)

var nowRelayOnly = time.Now

func serverNeedsPlaceholder(serverURL string) bool {
	value, ok := placeholderServers.Load(serverURL)
	if !ok {
		return false
	}
	if nowRelayOnly().Sub(value.(time.Time)) >= placeholderMemory {
		placeholderServers.Delete(serverURL)
		return false
	}
	return true
}

func rememberNeedsPlaceholder(serverURL string) {
	placeholderServers.Store(serverURL, nowRelayOnly())
}

// rejectsEmptyAddresses:会合面因为地址为空回了 400。老会合面的错误是
// bad_request "at least one address required";只认 400,不认别的状态码,
// 鉴权、限流等错误照旧往上报。
func rejectsEmptyAddresses(err error) bool {
	var statusErr *squic.StatusError
	return errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusBadRequest
}

// usableCandidate:能报给节点打洞的地址。未指定(:: / 0.0.0.0)、回环、链路本地、组播、
// 端口 0 都打不通,报上去只会让节点空等。allowLoopback 只给 STUN 也在本机的场合(本地测试)。
func usableCandidate(addr netip.AddrPort, allowLoopback bool) bool {
	ip := addr.Addr().Unmap()
	return addr.IsValid() && addr.Port() != 0 &&
		!ip.IsUnspecified() && (allowLoopback || !ip.IsLoopback()) &&
		!ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsMulticast()
}

func filterCandidates(addrs []netip.AddrPort, allowLoopback bool) []netip.AddrPort {
	out := addrs[:0:0]
	for _, addr := range addrs {
		if usableCandidate(addr, allowLoopback) {
			out = append(out, addr)
		}
	}
	return out
}

// stunOnLoopback:配置的 STUN 服务器在本机(只有本地测试会这样),这时反射地址本来就是回环地址。
func stunOnLoopback(servers []string) bool {
	for _, server := range servers {
		if addr, err := netip.ParseAddrPort(server); err == nil && addr.Addr().Unmap().IsLoopback() {
			return true
		}
	}
	return false
}
