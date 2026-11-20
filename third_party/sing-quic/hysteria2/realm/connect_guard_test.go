package realm

// connect_guard_test.go —— 施工单 WORKORDER_RENDEZVOUS_AUTH_REJECT_2026-11-19 §3 的单测。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testToken = "otk1.secret-token-value-for-tests-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// fakeRendezvous 是假会合面：/connect 按 status 回包，计数每个路径的请求数。
type fakeRendezvous struct {
	server   *httptest.Server
	mu       sync.Mutex
	status   int
	body     string
	connects atomic.Int32
	others   atomic.Int32
	delay    time.Duration
}

func newFakeRendezvous(t *testing.T, status int, body string) *fakeRendezvous {
	f := &fakeRendezvous{status: status, body: body}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		status, body, delay := f.status, f.body, f.delay
		f.mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/connect") {
			f.connects.Add(1)
		} else {
			f.others.Add(1)
		}
		if delay > 0 {
			time.Sleep(delay)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status == http.StatusOK && strings.HasSuffix(r.URL.Path, "/connect") {
			zero := strings.Repeat("00", 16)
			fmt.Fprintf(w, `{"addresses":["1.2.3.4:5"],"nonce":%q,"obfs":%q}`, zero, strings.Repeat("00", 32))
			return
		}
		if status == http.StatusOK {
			fmt.Fprint(w, `{"session_id":"s","ttl":30}`)
			return
		}
		fmt.Fprint(w, body)
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeRendezvous) set(status int, body string) {
	f.mu.Lock()
	f.status, f.body = status, body
	f.mu.Unlock()
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type captureLogger struct {
	mu    sync.Mutex
	lines []string
}

func (l *captureLogger) add(level string, args ...any) {
	l.mu.Lock()
	l.lines = append(l.lines, level+" "+fmt.Sprint(args...))
	l.mu.Unlock()
}
func (l *captureLogger) Trace(args ...any) { l.add("TRACE", args...) }
func (l *captureLogger) Debug(args ...any) { l.add("DEBUG", args...) }
func (l *captureLogger) Info(args ...any)  { l.add("INFO", args...) }
func (l *captureLogger) Warn(args ...any)  { l.add("WARN", args...) }
func (l *captureLogger) Error(args ...any) { l.add("ERROR", args...) }
func (l *captureLogger) Fatal(args ...any) { l.add("FATAL", args...) }
func (l *captureLogger) Panic(args ...any) { l.add("PANIC", args...) }

func (l *captureLogger) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.lines...)
}

type eventCapture struct {
	mu     sync.Mutex
	events []AuthRejectEvent
	json   []string
}

func (c *eventCapture) handler(event AuthRejectEvent) {
	encoded, _ := json.Marshal(event)
	c.mu.Lock()
	c.events = append(c.events, event)
	c.json = append(c.json, string(encoded))
	c.mu.Unlock()
}

func (c *eventCapture) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.events)
}

// setup 重置包级状态、注入时钟和上报出口。capture=nil 时不注册出口。
func setup(t *testing.T, capture *eventCapture) *fakeClock {
	t.Helper()
	resetGuardForTest()
	clock := &fakeClock{now: time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)}
	nowFunc = clock.Now
	if capture != nil {
		SetAuthRejectHandler(capture.handler)
	} else {
		SetAuthRejectHandler(nil)
	}
	t.Cleanup(func() {
		nowFunc = time.Now
		SetAuthRejectHandler(nil)
		resetGuardForTest()
	})
	return clock
}

func newTestClient(t *testing.T, f *fakeRendezvous, token string, log *captureLogger) *ControlClient {
	t.Helper()
	client, err := NewControlClient(f.server.URL, token, f.server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if log != nil {
		client.SetLogger(log)
	}
	return client
}

func doConnect(client *ControlClient, tag string) error {
	ctx := ContextWithOutboundTag(context.Background(), tag)
	metadata, _ := GeneratePunchMetadata()
	_, err := client.Connect(ctx, "egress-nj-01-hy2", []netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:1000")}, metadata)
	return err
}

func expectedFP(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])[:8]
}

// 用例 1：401 → 回调一次、字段齐全、token_fp 正确、JSON 与日志里没有 token 原文。
// 用例 11：K2 日志行逐字比对。
func TestConnect401ReportsOnceWithFields(t *testing.T) {
	capture := &eventCapture{}
	setup(t, capture)
	f := newFakeRendezvous(t, 401, `{"error":"invalid_token","message":"bad token"}`)
	log := &captureLogger{}
	client := newTestClient(t, f, testToken, log)

	err := doConnect(client, "residential-primary")
	var statusErr *StatusError
	if !errors.As(err, &statusErr) || statusErr.StatusCode != 401 {
		t.Fatalf("err = %v, want StatusError 401", err)
	}
	if capture.count() != 1 {
		t.Fatalf("回调次数 = %d, want 1", capture.count())
	}
	event := capture.events[0]
	want := AuthRejectEvent{
		Source:      "rendezvous",
		RealmID:     "egress-nj-01-hy2",
		OutboundTag: "residential-primary",
		Status:      401,
		Error:       "invalid_token",
		Message:     "bad token",
		TokenFP:     expectedFP(testToken),
	}
	if event != want {
		t.Fatalf("event = %+v, want %+v", event, want)
	}
	// JSON 字段名就是对外契约。
	var decoded map[string]any
	if err := json.Unmarshal([]byte(capture.json[0]), &decoded); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"source", "realm_id", "outbound_tag", "status", "error", "message", "token_fp"} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("JSON 缺字段 %q：%s", key, capture.json[0])
		}
	}
	if decoded["status"] != float64(401) {
		t.Errorf("status 应为整数 401，得到 %v", decoded["status"])
	}
	wantLine := "WARN realm: rendezvous auth rejected, status code: 401, error: invalid_token, realm_id: egress-nj-01-hy2, outbound_tag: residential-primary, token_fp: " + expectedFP(testToken)
	lines := log.all()
	if len(lines) != 1 || lines[0] != wantLine {
		t.Fatalf("日志 = %q, want [%q]", lines, wantLine)
	}
	for _, text := range append(lines, capture.json[0], err.Error()) {
		if strings.Contains(text, testToken) || strings.Contains(text, "secret-token") {
			t.Fatalf("输出里出现了 token 原文：%s", text)
		}
	}
}

// 用例 11：日志格式常量逐字比对定稿；空字段照写。
func TestAuthRejectLogLineVerbatim(t *testing.T) {
	const final = "realm: rendezvous auth rejected, status code: <401|403>, error: <error>, realm_id: <realm_id>, outbound_tag: <tag>, token_fp: <fp>"
	templ := strings.NewReplacer("%d", "<401|403>", "error: %s", "error: <error>", "realm_id: %s", "realm_id: <realm_id>",
		"outbound_tag: %s", "outbound_tag: <tag>", "token_fp: %s", "token_fp: <fp>").Replace(AuthRejectLogFormat)
	if templ != final {
		t.Fatalf("格式常量与定稿不一致：\n got %q\nwant %q", templ, final)
	}
	got := FormatAuthRejectLog(403, "", "r1", "", "abcd1234")
	if got != fmt.Sprintf(AuthRejectLogFormat, 403, "", "r1", "", "abcd1234") {
		t.Fatalf("FormatAuthRejectLog 与格式常量不一致：%q", got)
	}
	if got != "realm: rendezvous auth rejected, status code: 403, error: , realm_id: r1, outbound_tag: , token_fp: abcd1234" {
		t.Fatalf("空字段写法不对：%q", got)
	}
}

// 用例 2：冷却期内不发请求、返回同一个错误、不再回调；推进 5 分钟后再发、再报。
func TestConnect401CooldownPerToken(t *testing.T) {
	capture := &eventCapture{}
	clock := setup(t, capture)
	f := newFakeRendezvous(t, 401, `{"error":"invalid_token"}`)
	log := &captureLogger{}
	first := doConnect(newTestClient(t, f, testToken, log), "a")
	if first == nil {
		t.Fatal("want error")
	}
	for i := 0; i < 5; i++ {
		clock.Advance(time.Minute - time.Second)
		// 每次新建 ControlClient（五协议就是这样），冷却仍要生效。
		err := doConnect(newTestClient(t, f, testToken, log), "a")
		if err != first {
			t.Fatalf("冷却期内应返回同一个错误对象：got %v (%p), want %p", err, err, first)
		}
	}
	if n := f.connects.Load(); n != 1 {
		t.Fatalf("冷却期内发了请求：connects = %d, want 1", n)
	}
	if capture.count() != 1 || len(log.all()) != 1 {
		t.Fatalf("冷却期内不应再上报/打日志：回调 %d 次，日志 %d 行", capture.count(), len(log.all()))
	}
	clock.Advance(5 * time.Second) // 累计 5 分钟整
	if err := doConnect(newTestClient(t, f, testToken, log), "a"); err == nil || err == first {
		t.Fatalf("冷却期满应重新请求，got %v", err)
	}
	if n := f.connects.Load(); n != 2 {
		t.Fatalf("connects = %d, want 2", n)
	}
	if capture.count() != 2 || len(log.all()) != 2 {
		t.Fatalf("冷却期满后再收到 401 应再报一次：回调 %d 次，日志 %d 行", capture.count(), len(log.all()))
	}
}

// 用例 3：换一张 token 不受上一张的冷却影响。
func TestConnectCooldownDoesNotAffectOtherToken(t *testing.T) {
	capture := &eventCapture{}
	setup(t, capture)
	f := newFakeRendezvous(t, 401, `{"error":"invalid_token"}`)
	_ = doConnect(newTestClient(t, f, testToken, nil), "a")
	f.set(200, "")
	if err := doConnect(newTestClient(t, f, testToken+"-renewed", nil), "a"); err != nil {
		t.Fatalf("新 token 不应受冷却影响：%v", err)
	}
	if n := f.connects.Load(); n != 2 {
		t.Fatalf("connects = %d, want 2", n)
	}
	// 旧 token 仍在冷却。
	if err := doConnect(newTestClient(t, f, testToken, nil), "a"); err == nil {
		t.Fatal("旧 token 应仍在冷却")
	}
	if n := f.connects.Load(); n != 2 {
		t.Fatalf("旧 token 冷却期内发了请求：connects = %d", n)
	}
}

// 用例 4：403 account_inactive 与未知 error 值都按 403 处理并上报。
func TestConnect403AnyErrorCode(t *testing.T) {
	for _, code := range []string{"account_inactive", "forbidden_x"} {
		t.Run(code, func(t *testing.T) {
			capture := &eventCapture{}
			setup(t, capture)
			f := newFakeRendezvous(t, 403, fmt.Sprintf(`{"error":%q,"message":"m"}`, code))
			_ = doConnect(newTestClient(t, f, testToken, nil), "residential-backup")
			_ = doConnect(newTestClient(t, f, testToken, nil), "residential-backup")
			if capture.count() != 1 {
				t.Fatalf("回调次数 = %d, want 1", capture.count())
			}
			event := capture.events[0]
			if event.Status != 403 || event.Error != code || event.OutboundTag != "residential-backup" {
				t.Fatalf("event = %+v", event)
			}
			if n := f.connects.Load(); n != 1 {
				t.Fatalf("connects = %d, want 1", n)
			}
		})
	}
}

// 用例 5：503 不回调、不打日志；退避 1→2→4…封顶 30 秒；成功一次清零。
func TestConnect503Backoff(t *testing.T) {
	capture := &eventCapture{}
	clock := setup(t, capture)
	f := newFakeRendezvous(t, 503, `{"error":"rate_limited"}`)
	log := &captureLogger{}
	client := newTestClient(t, f, testToken, log)

	wantBackoffs := []time.Duration{1, 2, 4, 8, 16, 30, 30}
	for i, backoff := range wantBackoffs {
		backoff *= time.Second
		before := f.connects.Load()
		err := doConnect(client, "a")
		if f.connects.Load() != before+1 {
			t.Fatalf("第 %d 次：应发出请求", i)
		}
		// 退避期内直接返回同一错误，不发请求。
		clock.Advance(backoff - time.Millisecond)
		if again := doConnect(client, "a"); again != err {
			t.Fatalf("第 %d 次：退避期内应返回同一错误", i)
		}
		if f.connects.Load() != before+1 {
			t.Fatalf("第 %d 次：退避期 %v 内发了请求", i, backoff)
		}
		clock.Advance(time.Millisecond)
	}
	if capture.count() != 0 || len(log.all()) != 0 {
		t.Fatalf("503 不应上报/打日志：回调 %d，日志 %q", capture.count(), log.all())
	}
	// 成功一次清零。
	f.set(200, "")
	if err := doConnect(client, "a"); err != nil {
		t.Fatal(err)
	}
	f.set(503, `{"error":"rate_limited"}`)
	_ = doConnect(client, "a")
	clock.Advance(time.Second)
	before := f.connects.Load()
	_ = doConnect(client, "a")
	if f.connects.Load() != before+1 {
		t.Fatal("成功后应从 1 秒重新起算")
	}
	// 退避按出口计：另一个 realm_id 不受影响。
	other := f.connects.Load()
	metadata, _ := GeneratePunchMetadata()
	_, _ = client.Connect(context.Background(), "another-realm", []netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:1")}, metadata)
	if f.connects.Load() != other+1 {
		t.Fatal("另一个出口不应被退避挡住")
	}
}

// 用例 6：404 realm_not_found 不回调、不冷却。
func TestConnect404NotReported(t *testing.T) {
	capture := &eventCapture{}
	setup(t, capture)
	f := newFakeRendezvous(t, 404, `{"error":"realm_not_found","message":"realm not registered"}`)
	log := &captureLogger{}
	client := newTestClient(t, f, testToken, log)
	_ = doConnect(client, "a")
	_ = doConnect(client, "a")
	if capture.count() != 0 || len(log.all()) != 0 {
		t.Fatalf("404 不应上报：回调 %d，日志 %q", capture.count(), log.all())
	}
	if n := f.connects.Load(); n != 2 {
		t.Fatalf("404 不应冷却：connects = %d, want 2", n)
	}
}

// 用例 8：未注册回调、未设 logger 时不 panic，冷却 / 退避照常。
func TestConnectWithoutSinkStillCoolsDown(t *testing.T) {
	setup(t, nil)
	f := newFakeRendezvous(t, 401, `{"error":"invalid_token"}`)
	_ = doConnect(newTestClient(t, f, testToken, nil), "a")
	_ = doConnect(newTestClient(t, f, testToken, nil), "a")
	if n := f.connects.Load(); n != 1 {
		t.Fatalf("connects = %d, want 1", n)
	}
	f2 := newFakeRendezvous(t, 503, `{}`)
	c2 := newTestClient(t, f2, testToken+"x", nil)
	_ = doConnect(c2, "a")
	_ = doConnect(c2, "a")
	if n := f2.connects.Load(); n != 1 {
		t.Fatalf("503 connects = %d, want 1", n)
	}
	ReportNodeAuthRejected(testToken, "r", "t", 404, "x") // 未注册：no-op
}

// 用例 9：并发撞同一张 token，只发 1 次请求、只报 1 次（配合 -race）。
func TestConnectConcurrentSameToken(t *testing.T) {
	capture := &eventCapture{}
	setup(t, capture)
	f := newFakeRendezvous(t, 401, `{"error":"invalid_token"}`)
	f.delay = 50 * time.Millisecond
	var wg sync.WaitGroup
	errs := make([]error, 32)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = doConnect(newTestClient(t, f, testToken, nil), "a")
		}(i)
	}
	wg.Wait()
	if n := f.connects.Load(); n != 1 {
		t.Fatalf("connects = %d, want 1", n)
	}
	if capture.count() != 1 {
		t.Fatalf("回调次数 = %d, want 1", capture.count())
	}
	for i, err := range errs {
		if err != errs[0] {
			t.Fatalf("goroutine %d 拿到的错误不是同一个：%v", i, err)
		}
	}
}

// 稳态（token 已被会合面接受过）下 /connect 照常并发，不串行。
func TestConnectAdmittedTokenRunsConcurrently(t *testing.T) {
	setup(t, nil)
	f := newFakeRendezvous(t, 200, "")
	if err := doConnect(newTestClient(t, f, testToken, nil), "a"); err != nil {
		t.Fatal(err)
	}
	f.delay = 200 * time.Millisecond
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := doConnect(newTestClient(t, f, testToken, nil), "a"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("已放行的 token 被串行了：8 个请求耗时 %v", elapsed)
	}
}

// 用例 10：egress 端 Register / Heartbeat 收到 401 时行为与改动前一致：每次都发请求、
// 不冷却、不上报，返回的错误仍是包了一层的 StatusError。
func TestEgressRegisterHeartbeatUnaffected(t *testing.T) {
	capture := &eventCapture{}
	setup(t, capture)
	f := newFakeRendezvous(t, 401, `{"error":"invalid_token","message":"m"}`)
	log := &captureLogger{}
	client := newTestClient(t, f, testToken, log)
	for i := 0; i < 3; i++ {
		_, err := client.Register(context.Background(), "r", nil, nil)
		var statusErr *StatusError
		if !errors.As(err, &statusErr) || statusErr.StatusCode != 401 || !strings.HasPrefix(err.Error(), "register: control 401/invalid_token") {
			t.Fatalf("Register err = %v", err)
		}
		_, err = client.Heartbeat(context.Background(), "r", "session", nil, nil)
		if !errors.As(err, &statusErr) || !strings.HasPrefix(err.Error(), "heartbeat: control 401/") {
			t.Fatalf("Heartbeat err = %v", err)
		}
	}
	if n := f.others.Load(); n != 6 {
		t.Fatalf("egress 请求数 = %d, want 6（不应被冷却）", n)
	}
	if capture.count() != 0 || len(log.all()) != 0 {
		t.Fatal("egress 端不应上报")
	}
	// egress 端的 401 也不应让客户端 /connect 进入冷却。
	f.set(200, "")
	if err := doConnect(client, "a"); err != nil {
		t.Fatalf("Register 401 不应影响 Connect：%v", err)
	}
}

// ConnectCooldown：冷却期内给出与 Connect 相同的错误（调用方用它在 STUN 前短路）。
func TestConnectCooldownPrecheck(t *testing.T) {
	setup(t, nil)
	f := newFakeRendezvous(t, 403, `{"error":"account_inactive"}`)
	client := newTestClient(t, f, testToken, nil)
	if err := client.ConnectCooldown("egress-nj-01-hy2"); err != nil {
		t.Fatalf("首次不应在冷却：%v", err)
	}
	first := doConnect(client, "a")
	if err := client.ConnectCooldown("egress-nj-01-hy2"); err != first {
		t.Fatalf("ConnectCooldown = %v, want %v", err, first)
	}
}

// node_auth：同一张 token + outbound_tag 5 分钟一次；tag 不同各报各的。
func TestReportNodeAuthDedupe(t *testing.T) {
	capture := &eventCapture{}
	clock := setup(t, capture)
	msg := "authentication failed, status code: 404"
	ReportNodeAuthRejected(testToken, "r", "primary", 404, msg)
	ReportNodeAuthRejected(testToken, "r", "primary", 404, msg)
	ReportNodeAuthRejected(testToken, "r", "backup", 404, msg)
	if capture.count() != 2 {
		t.Fatalf("回调次数 = %d, want 2", capture.count())
	}
	want := AuthRejectEvent{Source: "node_auth", RealmID: "r", OutboundTag: "primary", Status: 404, Message: msg, TokenFP: expectedFP(testToken)}
	if capture.events[0] != want {
		t.Fatalf("event = %+v, want %+v", capture.events[0], want)
	}
	clock.Advance(AuthRejectCooldown)
	ReportNodeAuthRejected(testToken, "r", "primary", 404, msg)
	if capture.count() != 3 {
		t.Fatalf("5 分钟后应再报：回调次数 = %d", capture.count())
	}
}

// 冷却表不无限增长：闲置条目被清扫。
func TestGuardSweep(t *testing.T) {
	clock := setup(t, nil)
	f := newFakeRendezvous(t, 200, "")
	for i := 0; i < 20; i++ {
		_ = doConnect(newTestClient(t, f, fmt.Sprint("token-", i), nil), "a")
	}
	clock.Advance(guardIdleTTL + guardSweepInterval + time.Second)
	_ = doConnect(newTestClient(t, f, "fresh", nil), "a")
	guard.Lock()
	n := len(guard.tokens)
	guard.Unlock()
	if n != 1 {
		t.Fatalf("清扫后 tokens = %d, want 1", n)
	}
}

// 答复 Q1：reset 清掉 token 冷却、503 退避、node_auth 去重；清掉后再被拒要重新上报。
func TestResetConnectGuard(t *testing.T) {
	capture := &eventCapture{}
	setup(t, capture)
	f := newFakeRendezvous(t, 403, `{"error":"account_inactive"}`)
	log := &captureLogger{}
	_ = doConnect(newTestClient(t, f, testToken, log), "a")
	_ = doConnect(newTestClient(t, f, testToken, log), "a")
	if f.connects.Load() != 1 || capture.count() != 1 {
		t.Fatalf("前置：connects=%d 回调=%d", f.connects.Load(), capture.count())
	}
	ResetConnectGuard()
	_ = doConnect(newTestClient(t, f, testToken, log), "a")
	if f.connects.Load() != 2 {
		t.Fatalf("reset 后应立即重发：connects=%d", f.connects.Load())
	}
	if capture.count() != 2 || len(log.all()) != 2 {
		t.Fatalf("reset 后再被拒应重新上报：回调=%d 日志=%d", capture.count(), len(log.all()))
	}

	f503 := newFakeRendezvous(t, 503, `{}`)
	c := newTestClient(t, f503, testToken+"-503", nil)
	_ = doConnect(c, "a")
	_ = doConnect(c, "a")
	ResetConnectGuard()
	_ = doConnect(c, "a")
	if n := f503.connects.Load(); n != 2 {
		t.Fatalf("reset 应清 503 退避：connects=%d", n)
	}

	before := capture.count()
	ReportNodeAuthRejected(testToken, "r", "primary", 404, "x")
	ReportNodeAuthRejected(testToken, "r", "primary", 404, "x")
	ResetConnectGuard()
	ReportNodeAuthRejected(testToken, "r", "primary", 404, "x")
	if got := capture.count() - before; got != 2 {
		t.Fatalf("reset 应清 node_auth 去重：新增回调=%d, want 2", got)
	}
}

// reset 发生在探路请求途中：不 panic、不重复关通道、等待者不被永久挂住（配合 -race）。
func TestResetDuringInFlightProbe(t *testing.T) {
	setup(t, nil)
	f := newFakeRendezvous(t, 401, `{"error":"invalid_token"}`)
	f.delay = 100 * time.Millisecond
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			metadata, _ := GeneratePunchMetadata()
			_, err := newTestClient(t, f, testToken, nil).Connect(ctx, "r", []netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:1")}, metadata)
			if errors.Is(err, context.DeadlineExceeded) {
				t.Error("等待者被挂住直到超时")
			}
		}()
		if i == 4 {
			time.Sleep(20 * time.Millisecond)
			ResetConnectGuard()
		}
	}
	wg.Wait()
}
