package realm

import (
	"encoding/json"
	"errors"
	"sync"
	"testing"
)

func captureEvents(t *testing.T) func() []map[string]any {
	t.Helper()
	var (
		access sync.Mutex
		got    []map[string]any
	)
	SetEventSink(func(eventJSON string) {
		var m map[string]any
		_ = json.Unmarshal([]byte(eventJSON), &m)
		access.Lock()
		got = append(got, m)
		access.Unlock()
	})
	t.Cleanup(func() { SetEventSink(nil) })
	return func() []map[string]any {
		access.Lock()
		defer access.Unlock()
		return append([]map[string]any(nil), got...)
	}
}

func finishedTrace(outbound string, totalMs int64, failed bool) *Trace {
	trace := NewTrace("egress-x", "trojan")
	trace.SetOutbound(outbound)
	if failed {
		trace.Fail(FailStagePunch, errors.New("realm punch timeout"))
	} else {
		trace.HandshakeDone()
	}
	trace.Stages.TotalMs = &totalMs
	return trace
}

// TCP 系首探:两次建连(一次失败)之后第一次读到响应 → 一条 first_response,之后不再发。
func TestFirstResponseCountsDialsUntilFirstRead(t *testing.T) {
	events := captureEvents(t)
	const tag = "res-primary-fr1"
	t.Cleanup(func() { ResetFirstResponse(tag) })

	Emit(nil, finishedTrace(tag, 6500, true))
	Emit(nil, finishedTrace(tag, 1200, false))
	Emit(nil, finishedTrace("other-outbound-fr1", 999, false))
	t.Cleanup(func() { ResetFirstResponse("other-outbound-fr1") })

	hook := NewFirstResponseHook(nil, tag)
	if hook == nil {
		t.Fatal("hook nil while the window is open")
	}
	hook.Read(0)
	if len(events()) != 0 {
		t.Fatal("a zero-byte read must not count as a response")
	}
	hook.Read(10)
	hook.Read(10)
	NewFirstResponseHook(nil, tag).Read(5) // 窗口已关,返回 nil 钩子,安全

	got := events()
	if len(got) != 1 {
		t.Fatalf("got %d events, want 1: %v", len(got), got)
	}
	e := got[0]
	if e["kind"] != EventKindFirstResponse || e["outbound"] != tag || e["inner_protocol"] != "trojan" {
		t.Errorf("event header = %v", e)
	}
	if e["realm_dials_before_first_response"] != float64(2) || e["realm_dials_failed_before_first_response"] != float64(1) {
		t.Errorf("dials = %v failed = %v, want 2 / 1", e["realm_dials_before_first_response"], e["realm_dials_failed_before_first_response"])
	}
	if e["realm_dial_ms_before_first_response"] != float64(7700) {
		t.Errorf("dial ms = %v, want 7700", e["realm_dial_ms_before_first_response"])
	}
	if _, ok := e["first_response_ms"]; !ok {
		t.Error("first_response_ms missing")
	}
	if FirstResponsePending(tag) {
		t.Error("window still pending after the first response")
	}
	// 建连在窗口关了以后不再计;重开后重新计。
	Emit(nil, finishedTrace(tag, 100, false))
	ResetFirstResponse(tag)
	if !FirstResponsePending(tag) {
		t.Error("window not reopened after reset")
	}
	Emit(nil, finishedTrace(tag, 300, false))
	NewFirstResponseHook(nil, tag).Read(1)
	got = events()
	if len(got) != 2 || got[1]["realm_dials_before_first_response"] != float64(1) {
		t.Fatalf("after reset got %v, want a second event with 1 dial", got)
	}
}

// 没人要事件时不包装、不统计(生产路径零开销)。
func TestFirstResponseDisabledWithoutEventSink(t *testing.T) {
	SetEventSink(nil)
	if SummaryLogEnabled() {
		t.Skip("OTUN_SUMMARY_LOG set in environment")
	}
	if hook := NewFirstResponseHook(nil, "res-fr2"); hook != nil {
		t.Fatal("hook created without an event sink")
	}
	var nilHook *FirstResponseHook
	nilHook.Read(10) // 不 panic
}

// 还没建过连接就读到数据(不该发生,比如出站被别处拨过):不发事件。
func TestFirstResponseWithoutDialsEmitsNothing(t *testing.T) {
	events := captureEvents(t)
	const tag = "res-fr3"
	t.Cleanup(func() { ResetFirstResponse(tag) })
	FirstResponseSeen(nil, tag)
	if len(events()) != 0 {
		t.Fatal("event emitted without any dial")
	}
}
