package realm

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"

	squic "github.com/sagernet/sing-quic/hysteria2/realm"
	"github.com/sagernet/sing/common/logger"
)

// recordLogger 只记 Info 行,其他级别丢弃。
type recordLogger struct {
	logger.Logger
	access sync.Mutex
	lines  []string
}

func newRecordLogger() *recordLogger {
	return &recordLogger{Logger: logger.NOP()}
}

func (l *recordLogger) Info(args ...any) {
	l.access.Lock()
	defer l.access.Unlock()
	var b strings.Builder
	for _, arg := range args {
		if s, ok := arg.(string); ok {
			b.WriteString(s)
		}
	}
	l.lines = append(l.lines, b.String())
}

func (l *recordLogger) linesWithPrefix(prefix string) []string {
	l.access.Lock()
	defer l.access.Unlock()
	var out []string
	for _, line := range l.lines {
		if strings.HasPrefix(line, prefix) {
			out = append(out, line)
		}
	}
	return out
}

func resetEventState(t *testing.T) {
	t.Helper()
	resetSinks(t)
	t.Cleanup(func() {
		SetEventSink(nil)
		qualityExclusion.access.Lock()
		qualityExclusion.loaded = false
		qualityExclusion.hosts = nil
		qualityExclusion.owners = nil
		qualityExclusion.access.Unlock()
	})
}

// 直连成功:摘要给出 path=punch、地址族、分阶段耗时、建连种类、出站 tag。
func TestSummaryPathAndStagesPunch(t *testing.T) {
	resetEventState(t)
	trace := NewTrace("r1", "hysteria2")
	trace.SetAttemptKind("initial")
	trace.SetOutbound("hy2-jp")
	trace.STUNDone([]netip.AddrPort{netip.MustParseAddrPort("1.2.3.4:5")}, nil)
	trace.RendezvousDone(nil)
	trace.PunchDone(squic.PunchResult{PeerAddr: netip.MustParseAddrPort("5.6.7.8:9")}, "v6", "")
	trace.HandshakeDone()

	trace.access.Lock()
	summary := trace.summarize()
	trace.access.Unlock()
	if summary.Path != PathPunch || summary.PathFamily != "v6" {
		t.Fatalf("path = %q/%q", summary.Path, summary.PathFamily)
	}
	if summary.AttemptKind != "initial" || summary.Outbound != "hy2-jp" {
		t.Fatalf("kind/outbound = %q/%q", summary.AttemptKind, summary.Outbound)
	}
	if summary.STUNMs == nil || summary.RendezvousMs == nil || summary.PunchMs == nil || summary.HandshakeMs == nil {
		t.Fatalf("stage timings missing: %+v", summary)
	}
	encoded, _ := json.Marshal(summary)
	for _, field := range []string{`"stun_ms"`, `"rendezvous_ms"`, `"punch_ms"`, `"handshake_ms"`, `"path":"punch"`, `"path_family":"v6"`, `"attempt_kind":"initial"`, `"outbound":"hy2-jp"`} {
		if !strings.Contains(string(encoded), field) {
			t.Errorf("summary JSON missing %s: %s", field, encoded)
		}
	}
	if strings.Contains(string(encoded), "first_byte") {
		t.Errorf("first_byte_ms must not be in summary: %s", encoded)
	}
	if strings.Contains(string(encoded), "1.2.3.4") || strings.Contains(string(encoded), "5.6.7.8") {
		t.Errorf("summary leaked an address: %s", encoded)
	}
}

// 中继救回:path=relay;隧道没建成:不出 path。
func TestSummaryPathRelayAndFailed(t *testing.T) {
	resetEventState(t)
	relayed := NewTrace("r1", "hysteria2")
	relayed.Fail(FailStagePunch, errors.New("punch timeout"))
	relayed.RelayEstablished("9.9.9.9:443")
	relayed.HandshakeDone()
	relayed.access.Lock()
	summary := relayed.summarize()
	relayed.access.Unlock()
	if summary.Path != PathRelay || summary.PathFamily != "relay" {
		t.Fatalf("relay path = %q/%q", summary.Path, summary.PathFamily)
	}

	failed := NewTrace("r1", "hysteria2")
	failed.Fail(FailStageRendezvous, errors.New("timeout"))
	failed.access.Lock()
	summary = failed.summarize()
	failed.access.Unlock()
	if summary.Path != "" || summary.PathFamily != "" {
		t.Fatalf("failed attempt must not carry a path: %+v", summary)
	}
}

func TestEventSinkReceivesEvent(t *testing.T) {
	resetEventState(t)
	if EventsEnabled() {
		t.Fatal("events must be off by default")
	}
	var got []string
	SetEventSink(func(event string) { got = append(got, event) })
	if !EventsEnabled() {
		t.Fatal("events must be on after registering a sink")
	}
	EmitEvent(nil, PathSwitchEvent{Kind: EventKindPathSwitch, At: 1, From: "relay", To: "punch_v4", Reason: "direct_verified"})
	if len(got) != 1 || !strings.Contains(got[0], `"kind":"path_switch"`) || !strings.Contains(got[0], `"reason":"direct_verified"`) {
		t.Fatalf("got %v", got)
	}
}

// Windows 进程模式:OTUN_SUMMARY_LOG=1 打摘要行和事件行;不打含 IP 的完整轨迹行。
func TestSummaryLogLines(t *testing.T) {
	resetEventState(t)
	t.Setenv(SummaryLogEnv, "1")
	t.Setenv(ProbeTraceEnv, "")
	trace := Session("r1", "hysteria2")
	if trace == nil {
		t.Fatal("Session must be on when summary log is enabled")
	}
	trace.STUNDone([]netip.AddrPort{netip.MustParseAddrPort("1.2.3.4:5")}, nil)
	trace.HandshakeDone()
	log := newRecordLogger()
	Emit(log, trace)
	EmitEvent(log, ConnQualityEvent{Kind: EventKindConnQuality, Path: PathDirect, InnerProtocol: "hysteria2"})

	summaries := log.linesWithPrefix(SummaryLogPrefix + " ")
	if len(summaries) != 1 || strings.Contains(summaries[0], "1.2.3.4") {
		t.Fatalf("summary lines: %v", summaries)
	}
	if lines := log.linesWithPrefix(ProbeTraceLogPrefix); len(lines) != 0 {
		t.Fatalf("full trace line must not be logged without OTUN_PROBE_TRACE=1: %v", lines)
	}
	if lines := log.linesWithPrefix(EventLogPrefix + " "); len(lines) != 1 {
		t.Fatalf("event lines: %v", lines)
	}
}

// 🔴 回归:App 注册了摘要 sink、没设探针变量时,完整轨迹行(含 IP)不能进日志。
func TestFullTraceLineOnlyForProbe(t *testing.T) {
	resetEventState(t)
	t.Setenv(ProbeTraceEnv, "")
	SetSummarySink(func(Summary) {})
	log := newRecordLogger()
	trace := Session("r1", "tuic")
	trace.HandshakeDone()
	Emit(log, trace)
	if lines := log.linesWithPrefix(ProbeTraceLogPrefix); len(lines) != 0 {
		t.Fatalf("full trace logged for production sink: %v", lines)
	}
	t.Setenv(ProbeTraceEnv, "1")
	Emit(log, trace)
	if lines := log.linesWithPrefix(ProbeTraceLogPrefix); len(lines) != 1 {
		t.Fatalf("probe must still get the full trace line: %v", lines)
	}
}

func TestQualityProbeHosts(t *testing.T) {
	resetEventState(t)
	t.Setenv(QualityProbeHostsEnv, "")
	if !IsQualityProbeHost("WWW.Baidu.com.") {
		t.Fatal("default list must match case-insensitively with trailing dot")
	}
	if IsQualityProbeHost("") || IsQualityProbeHost("news.baidu.com") {
		t.Fatal("must be exact match")
	}
	SetQualityProbeHosts([]string{"probe.example.com"})
	if IsQualityProbeHost("www.baidu.com") || !IsQualityProbeHost("probe.example.com") {
		t.Fatal("SetQualityProbeHosts must replace the list")
	}
	SetQualityProbeHosts(nil)
	if IsQualityProbeHost("probe.example.com") {
		t.Fatal("empty list disables host matching")
	}
}

func TestQualityProbeHostsFromEnv(t *testing.T) {
	resetEventState(t)
	t.Setenv(QualityProbeHostsEnv, "a.example, b.example")
	if !IsQualityProbeHost("b.example") || IsQualityProbeHost("www.gstatic.com") {
		t.Fatal("env list must replace defaults")
	}
}

func TestQualityExcludedOwners(t *testing.T) {
	resetEventState(t)
	t.Setenv(QualityExcludedOwnersEnv, "")
	if IsQualityExcludedOwner([]string{"com.example"}, "") {
		t.Fatal("no owners configured")
	}
	SetQualityExcludedOwners([]string{"com.situstechnologies.OXray", "OTun.exe"})
	if !IsQualityExcludedOwner([]string{"com.other", "com.situstechnologies.oxray"}, "") {
		t.Fatal("package name must match case-insensitively")
	}
	if !IsQualityExcludedOwner(nil, `C:\Program Files\OTun\OTun.exe`) {
		t.Fatal("windows process path must match by file name")
	}
	if !IsQualityExcludedOwner(nil, "/Applications/OTun.app/Contents/MacOS/otun.exe") {
		t.Fatal("unix process path must match by file name")
	}
	if IsQualityExcludedOwner([]string{"com.other"}, "/usr/bin/curl") {
		t.Fatal("unrelated owner")
	}
}

func TestClassifySTUNResolveFailure(t *testing.T) {
	if got := classifyError(errors.New("realm STUN discovery: v4: no STUN servers resolved")); got != ErrCodeDNSFailure {
		t.Fatalf("got %q", got)
	}
	if got := classifyError(errors.New("realm STUN discovery: v4: no STUN responses received | v6: no STUN responses received")); got != ErrCodeNoSTUNResponse {
		t.Fatalf("got %q", got)
	}
}

// hy2 打洞成功但握手失败:不算有路径。TUIC 打洞成功(没有握手阶段):有路径。
func TestSummaryPathRules(t *testing.T) {
	resetEventState(t)
	hy2 := NewTrace("r1", "hysteria2")
	hy2.PunchDone(squic.PunchResult{PeerAddr: netip.MustParseAddrPort("5.6.7.8:9")}, "v4", "")
	hy2.Fail(FailStageHandshake, errors.New("auth"))
	if path, family := hy2.PathInfo(); path != "" || family != "" {
		t.Fatalf("handshake failure must not carry a path: %s/%s", path, family)
	}
	tuic := NewTrace("r1", "tuic")
	tuic.PunchDone(squic.PunchResult{PeerAddr: netip.MustParseAddrPort("5.6.7.8:9")}, "v4", "")
	if path, family := tuic.PathInfo(); path != PathPunch || family != "v4" {
		t.Fatalf("tuic punch: %s/%s", path, family)
	}
	tuicRelay := NewTrace("r1", "tuic")
	tuicRelay.Fail(FailStagePunch, errors.New("timeout"))
	tuicRelay.RelayEstablished("9.9.9.9:1")
	if path, family := tuicRelay.PathInfo(); path != PathRelay || family != "relay" {
		t.Fatalf("tuic relay: %s/%s", path, family)
	}
}
