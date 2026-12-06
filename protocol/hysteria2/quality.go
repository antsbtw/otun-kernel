package hysteria2

// quality.go —— 把 sing-quic hy2 的连接质量报告、路径切换翻译成 transport/realm 的事件,
// 并给每条流做 N2 归类(服务质量对齐 v0.3,2026-12-06)。见 transport/realm/probe_event.go。

import (
	"context"
	"runtime"
	"time"

	"github.com/sagernet/sing-box/adapter"
	realmtrace "github.com/sagernet/sing-box/transport/realm"
	"github.com/sagernet/sing-quic/hysteria2"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

// classifyFlow 给一次拨号归类,决定它算不算 N2 的用户流量:
//   - 没有入站信息 = 内核自己发起的(测速组 urltest、DNS 等)→ 排除,确定;
//   - 查得到连接归属(App 开了 route.find_process):App 自己 → 排除,其余 → 用户,都确定;
//   - 查不到归属:域名命中探测地址表 → 探测候选;否则按用户流算。两者都只是近似。
func classifyFlow(ctx context.Context, destination M.Socksaddr) hysteria2.FlowClass {
	metadata := adapter.ContextFrom(ctx)
	if metadata == nil || metadata.Inbound == "" {
		return hysteria2.FlowExcluded
	}
	// DNS 代查:DNS 路由把触发查询的那条流的元数据复制进 ctx,清空 Destination、
	// 把 Domain 换成被查的域名(dns/router.go Exchange / Lookup)。DoH 等经出站的拨号
	// 因此带着入站信息,却不是用户流:App 查探测域名会被当成"疑似探测"标近似,
	// 别的 App 的 DNS 会被当成用户流。真正的用户流随后会自己经过这里。
	if isDNSQueryContext(metadata) {
		return hysteria2.FlowExcluded
	}
	if owner := metadata.ProcessInfo; owner != nil {
		if isSelfOwner(owner) || realmtrace.IsQualityExcludedOwner(owner.AndroidPackageNames, owner.ProcessPath) {
			return hysteria2.FlowExcluded
		}
		return hysteria2.FlowUser
	}
	host := metadata.Domain
	if host == "" && destination.IsFqdn() {
		host = destination.Fqdn
	}
	if realmtrace.IsQualityProbeHost(host) {
		return hysteria2.FlowProbeCandidate
	}
	return hysteria2.FlowUserApprox
}

// isDNSQueryContext 报告元数据是不是 DNS 路由为一次查询派生的(见 classifyFlow)。
func isDNSQueryContext(metadata *adapter.InboundContext) bool {
	return metadata.QueryType != 0 || !metadata.Destination.IsValid()
}

// isSelfOwner:安卓上内核跑在 App 自己的 VPN 服务进程里,和 App 同一个 uid。
// App 的探测、接口请求、遥测上报经虚拟网卡进来时,归属就是这个 uid。
// 只在安卓上用这条:其他平台的 UserId 语义不同(Windows 上 os.Getuid() 恒为 -1)。
func isSelfOwner(owner *adapter.ConnectionOwner) bool {
	return runtime.GOOS == "android" && owner.UserId >= 0 && int(owner.UserId) == selfUID()
}

type qualityEmitter struct {
	logger  logger.Logger
	tag     string
	realmID string
}

func (e qualityEmitter) enabled() bool {
	return realmtrace.EventsEnabled()
}

func (e qualityEmitter) connQuality(report hysteria2.ConnQualityReport) {
	event := realmtrace.ConnQualityEvent{
		Kind:          realmtrace.EventKindConnQuality,
		At:            time.Now().UnixMilli(),
		Outbound:      e.tag,
		RealmID:       e.realmID,
		InnerProtocol: "hysteria2",
		DurationMs:    report.Duration.Milliseconds(),
		RTTSamples:    report.RTTSamples,
		CloseReason:   report.CloseReason,
	}
	switch {
	case !report.Realm:
		event.Path = realmtrace.PathDirect
	case report.Family == "relay":
		event.Path = realmtrace.PathRelay
		event.PathFamily = report.Family
	default:
		event.Path = realmtrace.PathPunch
		event.PathFamily = report.Family
	}
	if report.FirstResponseOK {
		ms := report.FirstResponse.Milliseconds()
		event.KernelFirstResponseMs = &ms
	}
	userTraffic := report.UserTraffic30s
	event.UserTraffic30s = &userTraffic
	event.UserTraffic30sSrc = realmtrace.TrafficSrcKernel
	if report.UserTrafficApprox {
		event.UserTraffic30sSrc = realmtrace.TrafficSrcKernelApprox
	}
	if report.RTTSamples > 0 {
		p50 := report.RTTP50.Milliseconds()
		p95 := report.RTTP95.Milliseconds()
		event.NodeRTTP50Ms = &p50
		event.NodeRTTP95Ms = &p95
	}
	stallCount := report.StallCount
	stallTotal := report.StallTotal.Milliseconds()
	event.StallCount = &stallCount
	event.StallTotalMs = &stallTotal
	realmtrace.EmitEvent(e.logger, event)
}

func (e qualityEmitter) pathSwitch(event hysteria2.PathSwitch) {
	realmtrace.EmitEvent(e.logger, realmtrace.PathSwitchEvent{
		Kind:     realmtrace.EventKindPathSwitch,
		At:       event.At.UnixMilli(),
		Outbound: e.tag,
		RealmID:  e.realmID,
		From:     event.From,
		To:       event.To,
		Reason:   event.Reason,
	})
}

// networkDownFunc 返回"现在是否没有默认网卡"的查询(内核网络暂停状态),给连接结束原因用。
// 没有 pause 管理器时返回 nil。
func networkDownFunc(ctx context.Context) func() bool {
	manager := service.FromContext[pause.Manager](ctx)
	if manager == nil {
		return nil
	}
	return manager.IsNetworkPaused
}
