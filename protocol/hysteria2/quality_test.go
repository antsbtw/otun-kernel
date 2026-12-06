package hysteria2

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	realmtrace "github.com/sagernet/sing-box/transport/realm"
	"github.com/sagernet/sing-quic/hysteria2"
	M "github.com/sagernet/sing/common/metadata"
)

func ctxWith(md *adapter.InboundContext) context.Context {
	return adapter.WithContext(context.Background(), md)
}

func TestClassifyFlow(t *testing.T) {
	t.Setenv(realmtrace.QualityProbeHostsEnv, "")
	t.Setenv(realmtrace.QualityExcludedOwnersEnv, "")
	realmtrace.SetQualityProbeHosts(realmtrace.DefaultQualityProbeHosts)
	realmtrace.SetQualityExcludedOwners([]string{"com.situstechnologies.OXray"})
	t.Cleanup(func() {
		realmtrace.SetQualityProbeHosts(realmtrace.DefaultQualityProbeHosts)
		realmtrace.SetQualityExcludedOwners(nil)
	})
	baidu := M.ParseSocksaddrHostPort("www.baidu.com", 443)
	other := M.ParseSocksaddrHostPort("example.org", 443)

	gstaticIP := M.ParseSocksaddrHostPort("142.250.1.1", 443)
	owner := func(pkg string) *adapter.ConnectionOwner {
		return &adapter.ConnectionOwner{UserId: -1, AndroidPackageNames: []string{pkg}}
	}

	cases := []struct {
		name string
		ctx  context.Context
		dest M.Socksaddr
		want hysteria2.FlowClass
	}{
		{"no metadata = kernel internal", context.Background(), other, hysteria2.FlowExcluded},
		{"no inbound = kernel internal", ctxWith(&adapter.InboundContext{Destination: other}), other, hysteria2.FlowExcluded},
		{"excluded package", ctxWith(&adapter.InboundContext{Inbound: "tun-in", Destination: baidu, ProcessInfo: owner("com.situstechnologies.OXray")}), baidu, hysteria2.FlowExcluded},
		{"other app is exact user even to probe host", ctxWith(&adapter.InboundContext{Inbound: "tun-in", Destination: baidu, ProcessInfo: owner("com.tencent.mm")}), baidu, hysteria2.FlowUser},
		{"no owner, probe host by fqdn", ctxWith(&adapter.InboundContext{Inbound: "tun-in", Destination: baidu}), baidu, hysteria2.FlowProbeCandidate},
		{"no owner, probe host by sniffed domain", ctxWith(&adapter.InboundContext{Inbound: "tun-in", Destination: gstaticIP, Domain: "www.gstatic.com"}), gstaticIP, hysteria2.FlowProbeCandidate},
		{"no owner, other host", ctxWith(&adapter.InboundContext{Inbound: "tun-in", Destination: other}), other, hysteria2.FlowUserApprox},
		// DNS 代查(dns/router.go 派生的 ctx:Destination 清空、Domain 为被查域名):不论归属都不算用户流。
		{"dns exchange for probe host, no owner", ctxWith(&adapter.InboundContext{Inbound: "tun-in", Domain: "www.gstatic.com", QueryType: 1}), M.ParseSocksaddrHostPort("8.8.8.8", 443), hysteria2.FlowExcluded},
		{"dns exchange for other app", ctxWith(&adapter.InboundContext{Inbound: "tun-in", Domain: "example.org", QueryType: 28, ProcessInfo: owner("com.tencent.mm")}), M.ParseSocksaddrHostPort("8.8.8.8", 443), hysteria2.FlowExcluded},
		{"dns lookup (no query type)", ctxWith(&adapter.InboundContext{Inbound: "tun-in", Domain: "example.org"}), M.ParseSocksaddrHostPort("8.8.8.8", 443), hysteria2.FlowExcluded},
	}
	for _, tc := range cases {
		if got := classifyFlow(tc.ctx, tc.dest); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

func TestQualityEmitterEvent(t *testing.T) {
	var events []string
	realmtrace.SetEventSink(func(e string) { events = append(events, e) })
	t.Cleanup(func() { realmtrace.SetEventSink(nil) })

	emitter := qualityEmitter{tag: "hy2-jp", realmID: "egress-jp-02"}
	emitter.connQuality(hysteria2.ConnQualityReport{
		Realm: true, Family: "relay", Duration: 90 * time.Second,
		FirstResponseOK: true, FirstResponse: 420 * time.Millisecond,
		UserTraffic30s: true, UserTrafficApprox: true,
		RTTP50: 80 * time.Millisecond, RTTP95: 210 * time.Millisecond, RTTSamples: 9,
		StallCount: 2, StallTotal: 3 * time.Second, CloseReason: "idle_timeout",
	})
	emitter.connQuality(hysteria2.ConnQualityReport{Realm: false, Duration: time.Second})
	emitter.pathSwitch(hysteria2.PathSwitch{At: time.UnixMilli(1700000000000), From: "relay", To: "punch_v4", Reason: "direct_verified"})

	if len(events) != 3 {
		t.Fatalf("events: %v", events)
	}
	var quality map[string]any
	if err := json.Unmarshal([]byte(events[0]), &quality); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"kind": "conn_quality", "outbound": "hy2-jp", "realm_id": "egress-jp-02", "inner_protocol": "hysteria2",
		"path": "relay", "path_family": "relay", "duration_ms": 90000.0,
		"kernel_first_response_ms": 420.0, "user_traffic_30s": true, "user_traffic_30s_src": "kernel_approx",
		"node_rtt_p50_ms": 80.0, "node_rtt_p95_ms": 210.0, "rtt_samples": 9.0,
		"stall_count": 2.0, "stall_total_ms": 3000.0, "close_reason": "idle_timeout",
	}
	for key, value := range want {
		if quality[key] != value {
			t.Errorf("%s = %v, want %v", key, quality[key], value)
		}
	}
	basic := events[1]
	if !strings.Contains(basic, `"path":"direct"`) || strings.Contains(basic, "kernel_first_response_ms") || strings.Contains(basic, "node_rtt") {
		t.Errorf("basic-line event: %s", basic)
	}
	if !strings.Contains(basic, `"user_traffic_30s":false`) || !strings.Contains(basic, `"user_traffic_30s_src":"kernel"`) {
		t.Errorf("user_traffic_30s=false must be present: %s", basic)
	}
	if !strings.Contains(events[2], `"at":1700000000000`) || !strings.Contains(events[2], `"to":"punch_v4"`) {
		t.Errorf("path switch: %s", events[2])
	}
}
