// Package tuic is OTun's thin glue that runs the TUIC overlay protocol over a
// realm-punched UDP hole — the first proof that "UDP-family protocols all ride
// the hole with zero encapsulation" (DEV M3).
//
// It does NOT reimplement TUIC. It reuses sing-quic's tuic.Client engine as a
// library (no fork) and feeds it OTun's punched hole via an underlay.Dialer:
// realm.Punch() opens the hole, the engine's normal QUIC/TLS handshake runs over
// it. The split "punch" + "protocol" (M2 + this) replaces the old
// "punch→QUIC welded" path.
//
// TLS is the CALLER's concern: pass the same aTLS.Config you would give a normal
// TUIC outbound. The glue stays dependency-light (sing-quic + sing only) and free
// of any opinion about certificates.
package tuic

import (
	"context"
	"net"
	"sync/atomic"

	"github.com/antsbtw/otun-s/underlay"
	"github.com/sagernet/sing-box/transport/realm"

	"github.com/sagernet/sing-quic/tuic"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	aTLS "github.com/sagernet/sing/common/tls"
)

// Options configures a TUIC-over-realm client. Realm carries the rendezvous
// coordinates (protocol-agnostic); the rest are TUIC's own parameters, passed
// straight through to the sing-quic engine.
type Options struct {
	// Realm is the rendezvous + STUN config used to punch the hole.
	Realm realm.Config
	// RealmID is the slot to connect to.
	RealmID string
	// OutboundTag 是发起拨号的出站 tag，供会合面鉴权失败上报（outbound_tag）。
	// TUIC 惰性打洞的 ctx 来自引擎，不是 Dial 的 ctx，所以在 punchFn 里挂。
	OutboundTag string

	// TLSConfig is the TUIC TLS client config (caller-built, e.g. via
	// sing-box's tls.NewClient). Required — TUIC runs over QUIC/TLS.
	TLSConfig aTLS.Config
	// UUID and Password are the TUIC credentials.
	UUID     [16]byte
	Password string
	// CongestionControl: "cubic" (default) | "new_reno" | "bbr".
	CongestionControl string
	// UDPStream / ZeroRTTHandshake mirror TUIC's options.
	UDPStream        bool
	ZeroRTTHandshake bool

	// Mode 选打洞路径（探针专用）。零值 = realm.ModeNormal，生产不设即原行为。
	Mode realm.PunchMode

	// Trace 探针注入的埋点。非 nil 时惰性打洞用它；nil 时保持 env 驱动的
	// realm.Session（每次惰性打洞各出一条）。★TUIC 惰性打洞可能重试多次，
	// 注入同一个 Trace 时后一次会覆盖前一次的字段 —— 探针每次探测只调一次
	// DialConn，实践中打洞恰好发生一次，可接受；要精确到每次打洞用 env 模式。
	Trace *realm.Trace
}

// Client is a TUIC overlay bound to one (lazily) punched hole. Build with Dial.
type Client struct {
	inner *tuic.Client
	lazy  *underlay.LazyDialer
}

// Dial stands up a TUIC client whose QUIC handshake will run over a realm-punched
// hole. The punch is LAZY: it does not happen here but on the TUIC engine's first
// actual dial (offer). This is deliberate — TUIC is given its dialer at
// construction, and an eager punch here would make a punch failure surface
// synchronously at outbound init, which is fatal in a client that builds
// outbounds at startup (a single STUN/rendezvous hiccup would crash the
// extension). Deferring matches the WrapStream protocols' lazy behavior. The
// returned Client's DialConn / ListenPacket carry traffic out the punched peer.
func Dial(ctx context.Context, opts Options) (*Client, error) {
	if opts.TLSConfig == nil {
		return nil, E.New("tuic-over-realm: TLS config is required")
	}
	// Lazy dialer: punches on first use. TUIC reads the real peer from the
	// returned conn's RemoteAddr, so the static ServerAddress is just a
	// placeholder the dialer ignores.
	//
	// 🔴 TUIC 是五协议里唯一**惰性打洞**的：punch 不发生在 Dial 里，而在 TUIC
	// 引擎首次真正拨号时。所以埋点不能像另外四个那样直线串联，只能把 trace
	// 挂进 punchFn —— 每次惰性打洞各出一条 trace（LazyDialer 会重复打洞重试，
	// 见其注释），这是事实，不要合并成一条。
	//
	// ★ 也因此 TUIC 的 trace 里没有 handshake_ms：QUIC/TLS 握手由 TUIC 引擎在
	// 拿到 conn 之后自己做，overlay 这层看不见终点。宁可留空也不填一个
	// 语义不同的值 —— 否则六行里 tuic 的 handshake_ms 与别人不是一把尺子。
	// punchFn 的选择：埋点开启 **或** 指定了非默认路径（探针）时，走带 trace/mode
	// 的版本；两者都不涉及时保持 realm.Punch 原样（生产惰性打洞逐字节不变）。
	// mode 经闭包捕获（punchFn 签名固定，不能加参）。
	// 🔴 TUIC 是唯一在 overlay 层显式判开关的协议（另外四个无条件走 SessionOr，
	// 靠 Session 返回 nil 实现零影响）。所以生产 sink 的开关必须在这里**也**认一次，
	// 否则 App 注册了 sink 却唯独 tuic 不出埋点 —— 六协议的尺子就不齐了。
	// 判 TraceSinkEnabled() 而非 Session()!=nil：此处只决定走哪条 punchFn，
	// 真正的 Trace 由闭包内每次惰性打洞各自创建（见上方注释）。
	// lastPath:最近一次打洞的路径,只有打洞走带 trace 的分支时才有(App 注册了摘要出口)。
	var lastPath atomic.Pointer[[2]string]
	// 直连连败改走中继(issue #12,见 relay_preference.go)。只在生产路径(ModeNormal)生效,
	// 探针指定的 PunchOnly / RelayOnly 照原样。
	preference := newRelayPreference(opts.Realm.Logger)
	mode := opts.Mode
	injected := opts.Trace
	// 每次打洞都带一份 trace:要靠它知道这次走的是直连还是中继。没开埋点时用私有 trace,
	// 不输出(Emit(nil) 是空操作),摘要行为与原先一致。
	punchOnce := func(ctx context.Context, cfg realm.Config, realmID string, punchMode realm.PunchMode) (*realm.PunchedConn, error) {
		emitted := realm.SessionOr(injected, realmID, "tuic")
		trace := emitted
		if trace == nil {
			trace = realm.NewTrace(realmID, "tuic")
		}
		if punchMode == realm.ModeRelayOnly {
			trace.SetPunchSkipped(realm.PunchSkippedRelayPreferred)
		}
		punched, err := realm.PunchTracedWithMode(ctx, cfg, realmID, trace, punchMode)
		// 打洞结束即输出:隧道是否可用由 prober 经真实往返判定,内核不自报 ok。
		realm.Emit(cfg.Logger, emitted)
		if err != nil {
			return nil, err
		}
		// 记下这次打洞落在哪条路上,给连接质量事件(N4b,见 quality.go)和中继偏好用。
		path, family := trace.PathInfo()
		lastPath.Store(&[2]string{path, family})
		preference.punched(path == realm.PathRelay)
		return punched, nil
	}
	punchFn := func(ctx context.Context, cfg realm.Config, realmID string) (*realm.PunchedConn, error) {
		if mode == realm.ModeNormal && preference.preferRelay() {
			punched, err := punchOnce(ctx, cfg, realmID, realm.ModeRelayOnly)
			if err == nil {
				return punched, nil
			}
			if cfg.Logger != nil {
				cfg.Logger.Warn("realm tuic: relay preferred but failed, punching anyway: ", err)
			}
		}
		return punchOnce(ctx, cfg, realmID, mode)
	}
	if opts.OutboundTag != "" {
		innerPunch, tag := punchFn, opts.OutboundTag
		punchFn = func(ctx context.Context, cfg realm.Config, realmID string) (*realm.PunchedConn, error) {
			return innerPunch(realm.ContextWithOutboundTag(ctx, tag), cfg, realmID)
		}
	}
	lazy := underlay.NewLazyDialer(opts.Realm, opts.RealmID, punchFn)
	connQuality, qualityEnabled := QualityOptions(opts.Realm.Logger, opts.OutboundTag, opts.RealmID, func() (string, string) {
		if p := lastPath.Load(); p != nil {
			return p[0], p[1]
		}
		return "", ""
	})
	inner, err := tuic.NewClient(tuic.ClientOptions{
		Context:           ctx,
		Dialer:            lazy,
		ServerAddress:     M.Socksaddr{Fqdn: "otun-realm.invalid", Port: 443}, // ignored by lazy dialer
		TLSConfig:         opts.TLSConfig,
		UUID:              opts.UUID,
		Password:          opts.Password,
		CongestionControl: opts.CongestionControl,
		UDPStream:         opts.UDPStream,
		ZeroRTTHandshake:  opts.ZeroRTTHandshake,
		ConnQuality:       connQuality,
		QualityEnabled:    qualityEnabled,
		HandshakeDone:     preference.handshakeDone,
	})
	if err != nil {
		return nil, E.Cause(err, "create tuic client")
	}
	return &Client{inner: inner, lazy: lazy}, nil
}

// DialConn opens a TCP-like proxied stream to destination through the TUIC
// tunnel (which itself rides the punched UDP hole).
func (c *Client) DialConn(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	return c.inner.DialConn(ctx, destination)
}

// ListenPacket opens a UDP-associated session through the TUIC tunnel.
func (c *Client) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	return c.inner.ListenPacket(ctx)
}

// Reset 断开当前 TUIC 连接和打洞得到的 socket,客户端仍可继续使用:下次拨号重新打洞。
// reason 作为连接结束的原因(App 复位时含 "app reset")。
func (c *Client) Reset(reason error) error {
	err := c.inner.CloseWithError(reason)
	if p := c.lazy.Punched(); p != nil {
		err = E.Errors(err, p.Close())
	}
	return err
}

// Close tears down the TUIC client and the underlying punched hole (if a punch
// has happened — the lazy dialer may never have been used).
func (c *Client) Close() error {
	err := c.inner.CloseWithError(net.ErrClosed)
	if p := c.lazy.Punched(); p != nil {
		err = E.Errors(err, p.Close())
	}
	return err
}
