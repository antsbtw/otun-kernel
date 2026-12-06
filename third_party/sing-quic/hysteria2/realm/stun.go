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
	runAttempt := func(deadline time.Time, pending map[stun.TransactionID]struct{}) ([]netip.AddrPort, error) {
		err := conn.SetReadDeadline(deadline)
		if err != nil {
			return nil, E.Cause(err, "set read deadline")
		}
		var addresses []netip.AddrPort
		for time.Now().Before(deadline) && len(pending) > 0 {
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
			_, isPending := pending[message.TransactionID]
			if !isPending {
				continue
			}
			delete(pending, message.TransactionID)
			address, parseErr := message.XORMappedAddress()
			if parseErr != nil {
				continue
			}
			addresses = append(addresses, address)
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
	runAttempt := func(deadline time.Time, pending map[stun.TransactionID]struct{}) ([]netip.AddrPort, error) {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		var addresses []netip.AddrPort
		for len(pending) > 0 {
			select {
			case <-ctx.Done():
				return addresses, ctx.Err()
			case <-timer.C:
				return addresses, nil
			case event := <-stunEvents:
				_, isPending := pending[event.Message.TransactionID]
				if !isPending {
					continue
				}
				delete(pending, event.Message.TransactionID)
				address, parseErr := event.Message.XORMappedAddress()
				if parseErr != nil {
					continue
				}
				addresses = append(addresses, address)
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

func transmitSTUNRequests(conn net.PacketConn, requests []stunRequest, pending map[stun.TransactionID]struct{}) error {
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
			continue
		}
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
// 6.5s so initial discovery does not stall startup for ~64s).
func runDiscoveryAttempts(
	ctx context.Context,
	conn net.PacketConn,
	requests []stunRequest,
	runAttempt func(deadline time.Time, pending map[stun.TransactionID]struct{}) ([]netip.AddrPort, error),
) ([]netip.AddrPort, int, error) {
	attemptTimeouts := []time.Duration{
		500 * time.Millisecond,
		2 * time.Second,
		4 * time.Second,
	}
	pending := make(map[stun.TransactionID]struct{}, len(requests))
	for _, request := range requests {
		pending[request.transactionID] = struct{}{}
	}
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
		if len(pending) == 0 {
			break
		}
		err = transmitSTUNRequests(conn, requests, pending)
		if err != nil {
			lastErr = err
		}
		deadline := time.Now().Add(attemptTimeout)
		addresses, attemptErr := runAttempt(deadline, pending)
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
