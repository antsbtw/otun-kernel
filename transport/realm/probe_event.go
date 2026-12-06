package realm

// probe_event.go —— 连接质量事件、路径切换事件的出口,以及 Windows 进程模式的摘要日志行
// (服务质量对齐 v0.3,2026-12-06;otun-service-quality 仓库共用约定 §2 C4、§7)。
//
// ★ 两种事件,一个出口:
//   - conn_quality:每条 QUIC 连接结束时一条(N1b、N2、N4b、N5);
//   - path_switch:当前连接换了地址族时一条(C4 path_switches[])。
//   两者都是 JSON 一行,带 "kind" 区分,经 SetEventSink 交给壳侧(libbox.SetRealmEventSink)。
//   不并进 SetSummarySink:摘要是"每次建连一条",事件是另一种节奏;而且 libbox 的
//   TelemetrySink 是 gomobile 接口,加方法会让壳侧不改代码就编不过。
//
// ★ Windows 进程模式(独立 sing-box 程序,没有 libbox 回调):
//   设环境变量 OTUN_SUMMARY_LOG=1,内核把摘要和事件各打一行日志:
//     OTUN_SUMMARY_V1 {摘要 JSON}
//     OTUN_EVENT_V1   {事件 JSON}
//   和 libbox 给的完全同字段,不含 IP。它取代读 OTUN_PROBE_TRACE_V1 完整轨迹行
//   (那一行含 IP,用户 12-06 决定诊断里的 IP 全部遮掉)。
//
// 🔴 隐私:事件里没有任何 IP、域名、目标地址。只有出站 tag、realm_id、地址族、计数和毫秒数。

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/sagernet/sing/common/logger"
)

// SummaryLogEnv 打开"摘要 / 事件日志行"(Windows 进程模式用)。只认 "1"。
const SummaryLogEnv = "OTUN_SUMMARY_LOG"

// SummaryLogPrefix / EventLogPrefix 是两种日志行的固定前缀。
const (
	SummaryLogPrefix = "OTUN_SUMMARY_V1"
	EventLogPrefix   = "OTUN_EVENT_V1"
)

// SummaryLogEnabled 报告是否打开了摘要日志行。
func SummaryLogEnabled() bool {
	return os.Getenv(SummaryLogEnv) == "1"
}

// 事件种类。
const (
	EventKindConnQuality = "conn_quality"
	EventKindPathSwitch  = "path_switch"
)

// user_traffic_30s_src 的取值(共用约定 v0.3 §7 N2,kernel_approx 为内核 12-06 回复新增)。
const (
	TrafficSrcKernel       = "kernel"
	TrafficSrcKernelApprox = "kernel_approx"
)

// ConnQualityEvent 是一条 QUIC 连接结束时的质量数据。
type ConnQualityEvent struct {
	Kind          string `json:"kind"`
	At            int64  `json:"at"` // UTC 毫秒,连接结束时刻
	Outbound      string `json:"outbound,omitempty"`
	RealmID       string `json:"realm_id,omitempty"`
	InnerProtocol string `json:"inner_protocol"`
	// Path:punch / relay(住宅面),direct(标准面)。PathFamily:v4 / v6 / relay,标准面为空。
	Path       string `json:"path,omitempty"`
	PathFamily string `json:"path_family,omitempty"`
	DurationMs int64  `json:"duration_ms"`

	// N1b:连接就绪后 30 秒内第一条用户流拿到节点响应的毫秒数;没有则不出字段。
	KernelFirstResponseMs *int64 `json:"kernel_first_response_ms,omitempty"`
	// N2:就绪后 30 秒内有没有用户流。Src:kernel / kernel_approx。只有 hy2 给。
	UserTraffic30s    *bool  `json:"user_traffic_30s,omitempty"`
	UserTraffic30sSrc string `json:"user_traffic_30s_src,omitempty"`
	// N4b:到节点的往返时间分位数(QUIC 自带 RTT,走中继时是客户端 → 中继 → 节点)。
	NodeRTTP50Ms *int64 `json:"node_rtt_p50_ms,omitempty"`
	NodeRTTP95Ms *int64 `json:"node_rtt_p95_ms,omitempty"`
	RTTSamples   int    `json:"rtt_samples"`
	// N5:一条用户流发出请求后 5 秒没有响应记一次;StallTotalMs 只算超过 5 秒后的等待。只有 hy2 给。
	StallCount   *int   `json:"stall_count,omitempty"`
	StallTotalMs *int64 `json:"stall_total_ms,omitempty"`
	// CloseReason:stall / direct_unverified / switched / network_change / idle_timeout / closed / conn_closed。
	CloseReason string `json:"close_reason,omitempty"`
}

// PathSwitchEvent 是当前连接换了地址族的事件(C4 path_switches[] 的一项)。
type PathSwitchEvent struct {
	Kind     string `json:"kind"`
	At       int64  `json:"at"` // UTC 毫秒
	Outbound string `json:"outbound,omitempty"`
	RealmID  string `json:"realm_id,omitempty"`
	// From / To:punch_v4 / punch_v6 / relay。
	From string `json:"from"`
	To   string `json:"to"`
	// Reason:direct_verified(后台直连重试验证通过后切过去)、stall、direct_unverified、
	// idle_timeout、network_change、closed、conn_closed(上一条连接因何结束)。
	Reason string `json:"reason"`
}

var eventSink struct {
	access sync.RWMutex
	fn     func(eventJSON string)
}

// SetEventSink 注册事件出口;传 nil 注销。回调同步执行,必须立即返回。
func SetEventSink(fn func(eventJSON string)) {
	eventSink.access.Lock()
	defer eventSink.access.Unlock()
	eventSink.fn = fn
}

// EventsEnabled 报告是否有人要事件(注册了出口,或打开了日志行)。
// 没人要时 hy2 不建质量统计,生产路径不多做任何事。
func EventsEnabled() bool {
	eventSink.access.RLock()
	enabled := eventSink.fn != nil
	eventSink.access.RUnlock()
	return enabled || SummaryLogEnabled()
}

// EmitEvent 把一个事件送到出口,并在打开了日志行时打一行。event 须是本文件的事件类型。
func EmitEvent(log logger.Logger, event any) {
	eventSink.access.RLock()
	fn := eventSink.fn
	eventSink.access.RUnlock()
	logLine := SummaryLogEnabled() && log != nil
	if fn == nil && !logLine {
		return
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		return
	}
	if fn != nil {
		fn(string(encoded))
	}
	if logLine {
		log.Info(EventLogPrefix, " ", string(encoded))
	}
}

// emitSummaryLine 在打开了日志行时把摘要打一行(由 Emit 调用)。
func emitSummaryLine(log logger.Logger, trace *Trace) {
	if log == nil || !SummaryLogEnabled() {
		return
	}
	trace.access.Lock()
	summary := trace.summarize()
	trace.access.Unlock()
	encoded, err := json.Marshal(summary)
	if err != nil {
		return
	}
	log.Info(SummaryLogPrefix, " ", string(encoded))
}

// ── N2 排除 App 探测(共用约定 v0.3 §7;内核 12-06 回复第二节)──
//
// 优先按"连接是谁发起的"排除:内核自己发起的(测速组、DNS)一律不算;查得到连接归属
// (App 在配置里开了 route.find_process)时,App 自己发起的不算。查不到归属时退回按域名:
// 命中探测地址表的流只在就绪后头几秒当探测,并标 kernel_approx。
// 专用探测域名定下来后,把它设成唯一的探测地址即可。

// DefaultQualityProbeHosts 是三端 12-06 报来的首次往返探测、泄漏检查地址。
var DefaultQualityProbeHosts = []string{
	"www.gstatic.com",
	"cp.cloudflare.com",
	"portal.situstechnologies.com",
	"www.qq.com",
	"www.baidu.com",
}

// 环境变量(Windows 进程模式用),逗号分隔。
const (
	QualityProbeHostsEnv     = "OTUN_QUALITY_PROBE_HOSTS"
	QualityExcludedOwnersEnv = "OTUN_QUALITY_EXCLUDE_OWNERS"
)

var qualityExclusion struct {
	access sync.RWMutex
	hosts  map[string]bool
	owners map[string]bool
	loaded bool
}

func toSet(values []string) map[string]bool {
	set := make(map[string]bool, len(values))
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if value != "" {
			set[value] = true
		}
	}
	return set
}

func splitList(value string) []string {
	return strings.Split(value, ",")
}

func loadQualityExclusionLocked() {
	if qualityExclusion.loaded {
		return
	}
	qualityExclusion.loaded = true
	if env := os.Getenv(QualityProbeHostsEnv); env != "" {
		qualityExclusion.hosts = toSet(splitList(env))
	} else if qualityExclusion.hosts == nil {
		qualityExclusion.hosts = toSet(DefaultQualityProbeHosts)
	}
	if env := os.Getenv(QualityExcludedOwnersEnv); env != "" {
		qualityExclusion.owners = toSet(splitList(env))
	}
}

// SetQualityProbeHosts 设置探测地址表(域名,精确匹配,不分大小写)。传空表表示不按域名排除。
func SetQualityProbeHosts(hosts []string) {
	qualityExclusion.access.Lock()
	defer qualityExclusion.access.Unlock()
	qualityExclusion.loaded = true
	qualityExclusion.hosts = toSet(hosts)
}

// SetQualityExcludedOwners 设置要排除的连接归属:安卓包名,或进程文件名(如 OTun.exe)。
func SetQualityExcludedOwners(owners []string) {
	qualityExclusion.access.Lock()
	defer qualityExclusion.access.Unlock()
	qualityExclusion.loaded = true
	qualityExclusion.owners = toSet(owners)
}

// IsQualityProbeHost 报告域名是否在探测地址表里。
func IsQualityProbeHost(host string) bool {
	if host == "" {
		return false
	}
	qualityExclusion.access.Lock()
	loadQualityExclusionLocked()
	hosts := qualityExclusion.hosts
	qualityExclusion.access.Unlock()
	return hosts[strings.ToLower(strings.TrimSuffix(host, "."))]
}

// IsQualityExcludedOwner 报告连接归属是否在排除表里:安卓包名任一命中,或进程文件名命中。
func IsQualityExcludedOwner(packageNames []string, processPath string) bool {
	qualityExclusion.access.Lock()
	loadQualityExclusionLocked()
	owners := qualityExclusion.owners
	qualityExclusion.access.Unlock()
	if len(owners) == 0 {
		return false
	}
	for _, name := range packageNames {
		if owners[strings.ToLower(name)] {
			return true
		}
	}
	if processPath != "" {
		base := processPath
		if i := strings.LastIndexAny(base, `/\`); i >= 0 {
			base = base[i+1:]
		}
		if owners[strings.ToLower(filepath.Base(base))] {
			return true
		}
	}
	return false
}
