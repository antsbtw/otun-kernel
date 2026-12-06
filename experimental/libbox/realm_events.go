package libbox

// realm_events.go —— 服务质量对齐 v0.3(2026-12-06,otun-service-quality 共用约定 §2 C4、§7)
// 的两个新出口,经 gomobile 交给壳侧:
//
//   - conn_quality:每条 QUIC 连接结束时一条(N1b kernel_first_response_ms、N2 user_traffic_30s、
//     N4b node_rtt_p50/p95_ms、N5 stall_count / stall_total_ms);
//   - path_switch:当前连接换了地址族时一条(C4 path_switches[] 的一项,{at, from, to, reason})。
//
// 字段见 transport/realm/probe_event.go。不含任何 IP、域名、目标地址。
//
// ★ 为什么另开一个接口,不往 TelemetrySink 里加方法:gomobile 接口加方法后,壳侧不实现
// 就编不过 —— 只升级 Libbox、还没改 App 的构建会直接坏掉。新接口不注册就什么都不发生。
//
// ★ 注册即开启:未注册时 hy2 不建质量统计(见 realm.EventsEnabled),生产路径不多做事。
// 用户关掉"发送诊断数据"时传 null 注销。

import (
	"strings"

	"github.com/sagernet/sing-box/transport/realm"
)

// RealmEventSink 是壳侧实现的事件接收口。eventJSON 是一个 JSON 对象,"kind" 区分种类。
//
// 🔴 实现必须立即返回(入队即走):回调跑在内核的连接收尾路径上。
type RealmEventSink interface {
	OnRealmEvent(eventJSON string)
}

// SetRealmEventSink 注册事件出口;传 null 注销。
func SetRealmEventSink(sink RealmEventSink) {
	if sink == nil {
		realm.SetEventSink(nil)
		return
	}
	realm.SetEventSink(sink.OnRealmEvent)
}

// SetQualityProbeHosts 设置 N2 排除用的探测地址表:逗号分隔的域名,精确匹配。
// 传空串表示不按域名排除。不调用时用内置表(三端 12-06 报来的探测地址)。
//
// 只在查不到连接归属时用:命中的流在连接就绪后头 10 秒当探测排除,并标 kernel_approx。
func SetQualityProbeHosts(hostsCSV string) {
	realm.SetQualityProbeHosts(splitCSV(hostsCSV))
}

// SetQualityExcludedOwners 设置 N2 排除用的连接归属:逗号分隔的安卓包名或进程文件名。
// 只有配置里开了 route.find_process、内核查得到连接归属时才生效。
// 安卓上 App 自己(和内核同一个 uid)的连接本来就排除,不用写进来。
//
// 🔴 安卓:route.find_process 会让内核调 PlatformInterface.FindConnectionOwner。
// 1.2.13 及以前的实现在 Android 9 及以下会让进程崩溃,只有加了系统版本判断的 App 版本才能打开。
func SetQualityExcludedOwners(ownersCSV string) {
	realm.SetQualityExcludedOwners(splitCSV(ownersCSV))
}

func splitCSV(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return strings.Split(value, ",")
}
