package realm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeConnectServer:只实现 /connect,记下每次请求带的地址。requireAddress=true 模拟老会合面
// (空地址回 400 bad_request)。应答不带中继,dialRelayOnly 拿到应答后以"没有中继"结束,
// 测试只看请求。
type fakeConnectServer struct {
	*httptest.Server
	requireAddress bool
	mu             sync.Mutex
	requests       [][]string
}

func startFakeConnectServer(t *testing.T, requireAddress bool) *fakeConnectServer {
	t.Helper()
	s := &fakeConnectServer{requireAddress: requireAddress}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/connect") {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Addresses []string `json:"addresses"`
			Nonce     string   `json:"nonce"`
			Obfs      string   `json:"obfs"`
		}
		if err := json.Unmarshal(body, &req); err != nil || req.Addresses == nil {
			// addresses 必须是数组(空数组也行),不能是 null 或缺省。
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad_request","message":"invalid json"}`))
			return
		}
		s.mu.Lock()
		s.requests = append(s.requests, req.Addresses)
		s.mu.Unlock()
		if s.requireAddress && len(req.Addresses) == 0 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad_request","message":"at least one address required"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"addresses": []string{}, "nonce": req.Nonce, "obfs": req.Obfs})
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *fakeConnectServer) take() [][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.requests
	s.requests = nil
	return out
}

func dialRelayOnlyOnce(t *testing.T, server *fakeConnectServer) *Trace {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	trace := NewTrace("egress-x", "trojan")
	cfg := Config{ServerURL: server.URL, Token: "otk1.test", HTTPClient: server.Client()}
	_, err := dialRelayOnly(ctx, cfg, "egress-x", trace)
	if err == nil || !strings.Contains(err.Error(), "no relay address") {
		t.Fatalf("want 'no relay address' after a successful /connect, got %v", err)
	}
	return trace
}

func resetPlaceholderMemory(t *testing.T) {
	t.Helper()
	placeholderServers.Clear()
	t.Cleanup(func() {
		placeholderServers.Clear()
		nowRelayOnly = time.Now
	})
}

// 新会合面:直接走中继只发一次 /connect,地址为空数组,不再报 [::]。
func TestRelayOnlySendsNoAddress(t *testing.T) {
	resetPlaceholderMemory(t)
	server := startFakeConnectServer(t, false)
	dialRelayOnlyOnce(t, server)
	requests := server.take()
	if len(requests) != 1 || len(requests[0]) != 0 {
		t.Fatalf("requests = %v, want one request with no address", requests)
	}
}

// 老会合面:空地址被 400 拒后退回占位地址;之后一小时内直接用占位地址,到期再试空地址。
func TestRelayOnlyFallsBackToPlaceholderOnOldRendezvous(t *testing.T) {
	resetPlaceholderMemory(t)
	now := time.Now()
	nowRelayOnly = func() time.Time { return now }
	server := startFakeConnectServer(t, true)

	trace := dialRelayOnlyOnce(t, server)
	requests := server.take()
	if len(requests) != 2 || len(requests[0]) != 0 || len(requests[1]) != 1 {
		t.Fatalf("first dial requests = %v, want [] then one placeholder", requests)
	}
	if trace.FailStage != FailStageCandidate {
		t.Fatalf("a rejected empty request must not mark the dial as a rendezvous failure: fail_stage=%q", trace.FailStage)
	}

	dialRelayOnlyOnce(t, server)
	if requests := server.take(); len(requests) != 1 || len(requests[0]) != 1 {
		t.Fatalf("within memory: requests = %v, want one placeholder request", requests)
	}

	now = now.Add(placeholderMemory)
	dialRelayOnlyOnce(t, server)
	if requests := server.take(); len(requests) != 2 || len(requests[0]) != 0 {
		t.Fatalf("after memory expires: requests = %v, want [] retried first", requests)
	}
}

func TestUsableCandidate(t *testing.T) {
	for addr, want := range map[string]bool{
		"203.0.113.7:40000":        true,
		"[2001:db8::1]:40000":      true,
		"[::ffff:203.0.113.7]:1":   true,
		"192.168.1.20:40000":       true, // 内网地址同一局域网内可能打得通,保留
		"[::]:51234":               false,
		"0.0.0.0:51234":            false,
		"127.0.0.1:51234":          false,
		"[::1]:51234":              false,
		"169.254.10.1:51234":       false,
		"[fe80::1]:51234":          false,
		"[ff02::1]:51234":          false,
		"203.0.113.7:0":            false,
		"[::ffff:0.0.0.0]:51234":   false,
		"[::ffff:127.0.0.1]:51234": false,
	} {
		if got := usableCandidate(netip.MustParseAddrPort(addr), false); got != want {
			t.Errorf("usableCandidate(%s) = %v, want %v", addr, got, want)
		}
	}
	if got := filterCandidates([]netip.AddrPort{netip.MustParseAddrPort("[::]:1")}, true); len(got) != 0 {
		t.Fatalf("filterCandidates kept %v", got)
	}
	// STUN 在本机(本地测试):回环地址保留,未指定地址照样去掉。
	if !usableCandidate(netip.MustParseAddrPort("127.0.0.1:5000"), true) {
		t.Fatal("loopback should be kept when STUN is on loopback")
	}
	if !stunOnLoopback([]string{"127.0.0.1:3478"}) || stunOnLoopback([]string{"74.125.250.129:19302"}) {
		t.Fatal("stunOnLoopback")
	}
}

func TestTracePunchSkippedInJSON(t *testing.T) {
	trace := NewTrace("egress-x", "trojan")
	trace.SetPunchSkipped(PunchSkippedRelayPreferred)
	out, err := json.Marshal(trace)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"punch_skipped":"relay_preferred"`) {
		t.Fatalf("punch_skipped missing: %s", out)
	}
	plain, _ := json.Marshal(NewTrace("egress-x", "trojan"))
	if strings.Contains(string(plain), "punch_skipped") {
		t.Fatalf("punch_skipped should be omitted when punching: %s", plain)
	}
}

// service-quality #35:双栈锥形 NAT(两族各一个反射地址)不能当成对称 NAT 去和中继竞速。
func TestShouldRaceRelayPerFamily(t *testing.T) {
	relay := []netip.AddrPort{netip.MustParseAddrPort("198.51.100.1:3000")}
	fam := func(ipv4 bool, responses int, addrs ...string) *familyConn {
		f := &familyConn{ipv4: ipv4, stunResponses: responses}
		for _, a := range addrs {
			f.localAddresses = append(f.localAddresses, netip.MustParseAddrPort(a))
		}
		return f
	}
	dualStackCone := []*familyConn{fam(true, 2, "203.0.113.7:40001"), fam(false, 2, "[2001:db8::7]:51234")}
	if shouldRaceRelay(ModeNormal, relay, dualStackCone) {
		t.Fatal("dual-stack cone NAT must not race the relay")
	}
	symmetricV4 := []*familyConn{fam(true, 2, "203.0.113.7:40001", "203.0.113.7:40002"), fam(false, 2, "[2001:db8::7]:51234")}
	if !shouldRaceRelay(ModeNormal, relay, symmetricV4) {
		t.Fatal("symmetric v4 NAT should race the relay")
	}
	if shouldRaceRelay(ModeNormal, nil, symmetricV4) || shouldRaceRelay(ModePunchOnly, relay, symmetricV4) {
		t.Fatal("no relay / punch-only must not race")
	}
}

// 后端 12-15:punch_skipped 要进 Summary(App 只镜像 Summary),和 punch_nonce 同一条。
func TestSummaryCarriesPunchSkipped(t *testing.T) {
	trace := NewTrace("egress-x", "trojan")
	trace.SetPunchSkipped(PunchSkippedNoCandidate)
	trace.access.Lock()
	summary := trace.summarize()
	trace.access.Unlock()
	out, _ := json.Marshal(summary)
	if !strings.Contains(string(out), `"punch_skipped":"no_candidate"`) {
		t.Fatalf("summary missing punch_skipped: %s", out)
	}
	plain := NewTrace("egress-x", "trojan")
	plain.access.Lock()
	out, _ = json.Marshal(plain.summarize())
	plain.access.Unlock()
	if strings.Contains(string(out), "punch_skipped") {
		t.Fatalf("punch_skipped should be omitted when punching: %s", out)
	}
}
