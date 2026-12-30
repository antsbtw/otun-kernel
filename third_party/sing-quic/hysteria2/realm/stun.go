package realm

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/sagernet/sing-quic/hysteria2/internal/stun"
	"github.com/sagernet/sing/common/batch"
	E "github.com/sagernet/sing/common/exceptions"
)

func ResolveSTUNServers(ctx context.Context, servers []string, resolver Resolver, ipv4, ipv6 bool) ([]netip.AddrPort, error) {
	if resolver == nil {
		return nil, E.New("realm: resolver is required")
	}
	group, ctx := batch.New[[]netip.AddrPort](ctx)
	for i, server := range servers {
		group.Go(strconv.Itoa(i), func() ([]netip.AddrPort, error) {
			host, port, err := net.SplitHostPort(server)
			if err != nil {
				host = server
				port = "3478"
			}
			portNumber, err := strconv.ParseUint(port, 10, 16)
			if err != nil {
				return nil, E.Cause(err, "resolve STUN port: ", port)
			}
			addr, parseErr := netip.ParseAddr(host)
			if parseErr == nil {
				addr = addr.Unmap()
				if addr.Is4() && !ipv4 {
					return nil, nil
				}
				if !addr.Is4() && !ipv6 {
					return nil, nil
				}
				return []netip.AddrPort{netip.AddrPortFrom(addr, uint16(portNumber))}, nil
			}
			addresses, err := resolver(ctx, host, ipv4, ipv6)
			if err != nil {
				return nil, E.Cause(err, "resolve STUN server: ", server)
			}
			entries := make([]netip.AddrPort, 0, len(addresses))
			for _, address := range addresses {
				entries = append(entries, netip.AddrPortFrom(address, uint16(portNumber)))
			}
			return entries, nil
		})
	}
	results, groupErr := group.WaitAndGetResult()
	if groupErr != nil {
		return nil, groupErr.Err
	}
	var resolved []netip.AddrPort
	for i := range servers {
		resolved = append(resolved, results[strconv.Itoa(i)].Value...)
	}
	if len(resolved) == 0 {
		return nil, E.New("no STUN servers resolved")
	}
	return resolved, nil
}

type stunRequest struct {
	server        netip.AddrPort
	rawMessage    []byte
	transactionID stun.TransactionID
}

func Discover(ctx context.Context, conn net.PacketConn, servers []netip.AddrPort) ([]netip.AddrPort, error) {
	addresses, _, err := DiscoverCounted(ctx, conn, servers)
	return addresses, err
}

// DiscoverCounted 同 Discover,另外返回收到了几个 STUN 回应(去重前)。
// 返回的地址是去重后的:锥形 NAT 下两台服务器看到同一个映射,只剩一个地址,
// 单看地址数分不出"锥形"和"只有一台回了"。判 NAT 类型要用回应数,见 GuessNATType。
func DiscoverCounted(ctx context.Context, conn net.PacketConn, servers []netip.AddrPort) ([]netip.AddrPort, int, error) {
	if len(servers) == 0 {
		return nil, 0, E.New("no STUN servers")
	}
	requests, err := buildSTUNRequests(servers)
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		_ = conn.SetReadDeadline(time.Time{})
	}()
	buffer := make([]byte, 1500)
	runAttempt := func(round *discoveryRound) ([]netip.AddrPort, error) {
		deadline := round.deadline
		err := conn.SetReadDeadline(deadline)
		if err != nil {
			return nil, E.Cause(err, "set read deadline")
		}
		var addresses []netip.AddrPort
		for time.Now().Before(deadline) && len(round.pending) > 0 {
			n, _, readErr := conn.ReadFrom(buffer)
			if readErr != nil {
				if E.IsTimeout(readErr) {
					return addresses, nil
				}
				return nil, E.Cause(readErr, "read STUN response")
			}
			message, parseErr := stun.Decode(buffer[:n])
			if parseErr != nil {
				continue
			}
			server, isPending := round.pending[message.TransactionID]
			if !isPending {
				continue
			}
			delete(round.pending, message.TransactionID)
			address, parseErr := message.XORMappedAddress()
			if parseErr != nil {
				continue
			}
			addresses = append(addresses, address)
			if next := round.answered(server); !next.Equal(deadline) {
				deadline = next
				err = conn.SetReadDeadline(deadline)
				if err != nil {
					return nil, E.Cause(err, "set read deadline")
				}
			}
		}
		return addresses, nil
	}
	return runDiscoveryAttempts(ctx, conn, requests, runAttempt)
}

// GuessNATType 按地址族判 NAT 类型,只用于统计(摘要的 nat_type),不用于建连决策。
// 每族:去重后有两个以上不同映射 → symmetric;只有一个映射、且至少两台服务器回了 → cone;
// 其余(只有一台回、没有回应)→ 判不了。各族合并:任一族 symmetric 即 symmetric,
// 否则任一族 cone 即 cone,否则返回空串。
// 🔴 不能把 v4、v6 的地址放在一起比:双栈设备两族的地址必然不同,会被误判成 symmetric。
func GuessNATType(families []STUNFamilyResult) string {
	cone := false
	for _, family := range families {
		switch {
		case len(family.Addresses) >= 2:
			return "symmetric"
		case len(family.Addresses) == 1 && family.Responses >= 2:
			cone = true
		}
	}
	if cone {
		return "cone"
	}
	return ""
}

// STUNFamilyResult 是一个地址族的 STUN 结果(去重后的地址、去重前的回应数)。
type STUNFamilyResult struct {
	Addresses []netip.AddrPort
	Responses int
}

func DiscoverDemuxed(ctx context.Context, conn *PunchPacketConn, servers []netip.AddrPort) ([]netip.AddrPort, error) {
	if len(servers) == 0 {
		return nil, E.New("no STUN servers")
	}
	requests, err := buildSTUNRequests(servers)
	if err != nil {
		return nil, err
	}
	stunEvents := conn.STUNEvents()
	runAttempt := func(round *discoveryRound) ([]netip.AddrPort, error) {
		deadline := round.deadline
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		var addresses []netip.AddrPort
		for len(round.pending) > 0 {
			select {
			case <-ctx.Done():
				return addresses, ctx.Err()
			case <-timer.C:
				return addresses, nil
			case event := <-stunEvents:
				server, isPending := round.pending[event.Message.TransactionID]
				if !isPending {
					continue
				}
				delete(round.pending, event.Message.TransactionID)
				address, parseErr := event.Message.XORMappedAddress()
				if parseErr != nil {
					continue
				}
				addresses = append(addresses, address)
				if next := round.answered(server); !next.Equal(deadline) {
					deadline = next
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(time.Until(deadline))
				}
			}
		}
		return addresses, nil
	}
	addresses, _, err := runDiscoveryAttempts(ctx, conn, requests, runAttempt)
	return addresses, err
}

func buildSTUNRequests(servers []netip.AddrPort) ([]stunRequest, error) {
	requests := make([]stunRequest, 0, len(servers))
	for _, server := range servers {
		message, err := stun.NewBindingRequest()
		if err != nil {
			return nil, E.Cause(err, "build STUN request")
		}
		requests = append(requests, stunRequest{
			server:        server,
			rawMessage:    message.Raw,
			transactionID: message.TransactionID,
		})
	}
	return requests, nil
}

// stunSettleGrace 是"每个地址族都已拿到至少一个映射地址"之后，再等其余 STUN
// 目标应答的最长时间。
//
// #76（2026-12-29）：原先只要还有一个目标没应答（len(pending)>0）就按
// 0.5→2→4s 重发再等，即使 Google 早已在几十毫秒内应答。生产 4 个目标（Google
// v4/v6 + 小米北京 v4×2）里，海外节点到北京往返约 250ms、丢包约 5%，于是约
// 5.5% 的 /connect 多等 6.5s、2.8% 多等 3s（节点要先拿到新地址才回报会合面）。
// 现在：某个地址族只要有一个应答就算到齐；所有发出过请求的地址族都到齐后，
// 截止时间取「首次发出 + stunMinWindow」与「到齐 + stunSettleGrace」中较晚的
// 一个，到点即返回，不再为个别丢包的目标重发。一个地址都还没拿到的地址族，
// 仍走原来的三轮重发。
//
// stunMinWindow（内核 #76 评审）：Google 约 20ms 就回，若只等「到齐 + 300ms」，
// 窗口约 320ms 就关；美国/欧洲节点到小米北京往返约 250ms，稍有抖动就收不到第二个
// v4 映射。节点 NAT 按目标换端口时，客户端靠两个映射猜端口
// （punch_engine.go 的端口预测），所以从首次发出起至少等满 0.5s（= 原第一轮）。
var (
	stunSettleGrace = 300 * time.Millisecond
	stunMinWindow   = 500 * time.Millisecond
)

// stunAttemptTimeouts 是三轮重发各自的等待时间。var 而非 const：只为单测能缩短。
var stunAttemptTimeouts = []time.Duration{
	500 * time.Millisecond,
	2 * time.Second,
	4 * time.Second,
}

// discoveryRound 是一轮 STUN 等待的状态，交给各 runAttempt 实现。
type discoveryRound struct {
	// pending：还没应答的请求，值是该请求发往的 STUN 服务器（用来判地址族）。
	pending  map[stun.TransactionID]netip.AddrPort
	deadline time.Time
	tracker  *familyTracker
}

// answered 记一次带映射地址的应答，返回本轮新的截止时间。刚到齐的那一次把截止
// 时间改成 max(首次发出 + stunMinWindow, 现在 + stunSettleGrace)：可能提前（后续
// 轮次），也可能略晚于本轮原截止（第一轮末尾才到齐时）。
func (r *discoveryRound) answered(server netip.AddrPort) time.Time {
	wasSettled := r.tracker.settled()
	if r.tracker.answer(server) && !wasSettled {
		settle := time.Now().Add(stunSettleGrace)
		if floor := r.tracker.firstSent.Add(stunMinWindow); floor.After(settle) {
			settle = floor
		}
		r.deadline = settle
	}
	return r.deadline
}

// familyTracker 记哪些地址族发出过请求、哪些已拿到映射地址。
type familyTracker struct {
	sent      map[bool]bool // key: 服务器是否 IPv4
	answered  map[bool]bool
	firstSent time.Time // 第一次成功发出请求的时间
}

func newFamilyTracker() *familyTracker {
	return &familyTracker{sent: make(map[bool]bool, 2), answered: make(map[bool]bool, 2)}
}

func serverIs4(server netip.AddrPort) bool { return server.Addr().Unmap().Is4() }

func (t *familyTracker) markSent(server netip.AddrPort) {
	if t.firstSent.IsZero() {
		t.firstSent = time.Now()
	}
	t.sent[serverIs4(server)] = true
}

// answer 记一个地址族的应答；返回记完后是否所有发出过请求的地址族都已到齐。
func (t *familyTracker) answer(server netip.AddrPort) bool {
	t.answered[serverIs4(server)] = true
	return t.settled()
}

func (t *familyTracker) settled() bool {
	if len(t.sent) == 0 {
		return false
	}
	for family := range t.sent {
		if !t.answered[family] {
			return false
		}
	}
	return true
}

func transmitSTUNRequests(conn net.PacketConn, requests []stunRequest, pending map[stun.TransactionID]netip.AddrPort, tracker *familyTracker) error {
	var sendErr error
	sent := 0
	for _, request := range requests {
		_, isPending := pending[request.transactionID]
		if !isPending {
			continue
		}
		_, err := conn.WriteTo(request.rawMessage, net.UDPAddrFromAddrPort(request.server))
		if err != nil {
			sendErr = E.Errors(sendErr, E.Cause(err, "send STUN request to ", request.server))
			// 发不出去的请求永远不会有应答，必须移出 pending。否则 runAttempt 以
			// len(pending)>0 为循环条件，会把三轮 0.5+2+4s 全部等满：2026-09-29
			// egress-nn-02 无 IPv6 路由，ResolveSTUNServers 仍解析出 Google 的 v6
			// 地址 → sendto ENETUNREACH → 每次 STUN 恒 6.5s → 客户端 rendezvous
			// 中位 6.8s（有 v6 的 nn-01 仅 0.35s）。发不出去的地址族也不计入
			// tracker.sent，不会拦着"到齐"。
			delete(pending, request.transactionID)
			continue
		}
		tracker.markSent(request.server)
		sent++
	}
	if sent == 0 {
		if sendErr != nil {
			return sendErr
		}
		return E.New("no STUN requests sent")
	}
	return sendErr
}

// runDiscoveryAttempts retransmits the still-pending STUN requests up to three
// times with growing per-attempt timeouts (RFC 5389-style backoff, capped near
// 6.5s so initial discovery does not stall startup for ~64s). Once every address
// family that was sent to has at least one mapped address, it waits until
// max(first send + stunMinWindow, settle + stunSettleGrace) for the rest and stops
// retransmitting (#76).
func runDiscoveryAttempts(
	ctx context.Context,
	conn net.PacketConn,
	requests []stunRequest,
	runAttempt func(round *discoveryRound) ([]netip.AddrPort, error),
) ([]netip.AddrPort, int, error) {
	attemptTimeouts := stunAttemptTimeouts
	pending := make(map[stun.TransactionID]netip.AddrPort, len(requests))
	for _, request := range requests {
		pending[request.transactionID] = request.server
	}
	tracker := newFamilyTracker()
	seen := make(map[netip.AddrPort]bool)
	var result []netip.AddrPort
	responses := 0
	var lastErr error
	for _, attemptTimeout := range attemptTimeouts {
		err := ctx.Err()
		if err != nil {
			lastErr = err
			break
		}
		if len(pending) == 0 || tracker.settled() {
			break
		}
		err = transmitSTUNRequests(conn, requests, pending, tracker)
		if err != nil {
			lastErr = err
		}
		round := &discoveryRound{
			pending:  pending,
			deadline: time.Now().Add(attemptTimeout),
			tracker:  tracker,
		}
		addresses, attemptErr := runAttempt(round)
		responses += len(addresses)
		for _, address := range addresses {
			if !seen[address] {
				seen[address] = true
				result = append(result, address)
			}
		}
		if attemptErr != nil {
			if E.IsCanceled(attemptErr) {
				lastErr = attemptErr
				break
			}
			return nil, responses, attemptErr
		}
	}
	if len(result) > 0 {
		return result, responses, nil
	}
	if lastErr != nil {
		return nil, responses, lastErr
	}
	return nil, responses, E.New("no STUN responses received")
}
