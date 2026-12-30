package shadowsocks

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/common/otunrealm"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"

	otunss "github.com/sagernet/sing-box/overlay/shadowsocks"
	otunrealmlib "github.com/sagernet/sing-box/transport/realm"
)

// realmDialer dials a FRESH Shadowsocks-over-realm conn per call. Like Trojan, a
// WrapStream carries exactly one SS stream (single use), so each DialContext
// punches its own hole. SS's AEAD provides ciphering; the only TLS is the outer
// WrapStream (QUIC) TLS. Client and server MUST use the same SS library/version
// (otun-s uses sing-shadowsocks v1) — a cross-version mismatch decodes the
// request but fails the response AEAD framing (real-device-only pitfall).
type realmDialer struct {
	// outboundTag 是本出站的 tag，拨号时挂进 ctx，供会合面鉴权失败上报（outbound_tag）。
	outboundTag string
	// preference:本出站的打洞连败计数(#15 第 1 条);InterfaceUpdated 时清零。
	preference  *otunrealmlib.RelayPreference
	realmConfig otunrealmlib.Config
	realmID     string
	wrapTLS     tls.Config
	method      string
	password    string
}

func newRealmDialer(ctx context.Context, logger log.ContextLogger, tag string, options option.ShadowsocksOutboundOptions) (*realmDialer, error) {
	if options.Server != "" || options.ServerPort != 0 {
		return nil, E.New("realm conflicts with server and server_port")
	}
	if options.TLS == nil || !options.TLS.Enabled {
		return nil, E.New("realm requires tls (the outer WrapStream/QUIC TLS)")
	}
	if options.Plugin != "" {
		return nil, E.New("realm conflicts with plugin")
	}
	if common.PtrValueOrDefault(options.UDPOverTCP).Enabled {
		return nil, E.New("realm conflicts with udp_over_tcp")
	}
	if common.PtrValueOrDefault(options.Multiplex).Enabled {
		return nil, E.New("realm conflicts with multiplex")
	}
	serverName, err := otunrealm.TLSServerName(options.Realm)
	if err != nil {
		return nil, err
	}
	wrapTLS, err := tls.NewClient(ctx, logger, serverName, common.PtrValueOrDefault(options.TLS))
	if err != nil {
		return nil, err
	}
	realmConfig, err := otunrealm.BuildConfig(ctx, logger, options.DialerOptions, options.Realm)
	if err != nil {
		return nil, err
	}
	return &realmDialer{
		outboundTag: tag,
		realmConfig: realmConfig,
		preference:  otunrealmlib.NewRelayPreference(realmConfig.Logger, tag),
		realmID:     options.Realm.RealmID,
		wrapTLS:     wrapTLS,
		method:      options.Method,
		password:    options.Password,
	}, nil
}

func (d *realmDialer) DialConn(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	ctx = otunrealmlib.ContextWithOutboundTag(ctx, d.outboundTag)
	overlayConn, err := otunss.Dial(ctx, otunss.Options{
		RelayPreference: d.preference,
		Realm:           d.realmConfig,
		RealmID:         d.realmID,
		WrapTLS:         d.wrapTLS,
		Method:          d.method,
		Password:        d.password,
	})
	if err != nil {
		return nil, E.Cause(err, "shadowsocks-realm dial")
	}
	stream, err := overlayConn.DialConn(ctx, destination)
	if err != nil {
		_ = overlayConn.Close()
		return nil, err
	}
	return &realmStreamConn{
		Conn:          stream,
		overlay:       overlayConn,
		firstResponse: otunrealmlib.NewFirstResponseHook(d.realmConfig.Logger, d.outboundTag),
	}, nil
}

// realmStreamConn ties the SS stream lifetime to its owning overlay conn
// (punched hole + WrapStream) so closing the stream frees the hole.
type realmStreamConn struct {
	net.Conn
	overlay *otunss.Client
	// firstResponse:出站第一次读到响应时上报 first_response(service-quality #60);窗口关了为 nil。
	firstResponse *otunrealmlib.FirstResponseHook
}

func (c *realmStreamConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.firstResponse.Read(n)
	return n, err
}

func (c *realmStreamConn) Close() error {
	return c.overlay.Close()
}
