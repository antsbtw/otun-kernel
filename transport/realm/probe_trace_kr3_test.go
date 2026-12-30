package realm

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	squic "github.com/sagernet/sing-quic/hysteria2/realm"
)

// KR3(service-quality #16):打洞失败 → 中继接上 → 中继上握手失败。
// fail_stage 保持第一个卡点 punch,final_fail_stage 是真正的死因 handshake,没有 path。
func TestTraceFinalFailStageRelayHandshake(t *testing.T) {
	trace := NewTrace("x", "hysteria2")
	trace.Fail(FailStagePunch, errors.New("realm punch timeout"))
	trace.SetRelayFallback(RelayFallbackPunchFailed)
	trace.RelayEstablished("192.0.2.9:3478")
	trace.Fail(FailStageHandshake, errors.New("timeout: handshake did not complete in time"))

	summary := trace.summarize()
	if summary.FailStage != FailStagePunch {
		t.Errorf("fail_stage = %q, want punch", summary.FailStage)
	}
	if summary.FinalFailStage != FailStageHandshake {
		t.Errorf("final_fail_stage = %q, want handshake", summary.FinalFailStage)
	}
	if summary.FinalErrorCode == "" {
		t.Error("final_error_code empty")
	}
	if summary.Path != "" || summary.PathFamily != "" {
		t.Errorf("path = %q/%q, want empty: the relay path never carried a tunnel", summary.Path, summary.PathFamily)
	}
	if summary.HandshakeResult != "fail" || summary.HandshakePath != "relay" {
		t.Errorf("handshake = %q via %q, want fail via relay", summary.HandshakeResult, summary.HandshakePath)
	}
	if summary.RelayFallback != RelayFallbackPunchFailed {
		t.Errorf("relay_fallback = %q, want punch_failed", summary.RelayFallback)
	}
}

// 打洞失败、中继报到也失败:final_fail_stage = relay。
func TestTraceFinalFailStageRelayJoin(t *testing.T) {
	trace := NewTrace("x", "trojan")
	trace.Fail(FailStagePunch, errors.New("realm punch timeout"))
	trace.RelayFailed(errors.New("relay join timeout"))
	summary := trace.summarize()
	if summary.FailStage != FailStagePunch || summary.FinalFailStage != FailStageRelay {
		t.Errorf("fail_stage / final = %q / %q, want punch / relay", summary.FailStage, summary.FinalFailStage)
	}
	if summary.HandshakeResult != "" {
		t.Errorf("handshake_result = %q, want empty (never reached the handshake)", summary.HandshakeResult)
	}
}

// 中继救回并握手成功:final_fail_stage 清空,handshake_result=ok,fail_stage 仍是 punch(打洞成功率口径不变)。
func TestTraceFinalFailStageClearedOnSuccess(t *testing.T) {
	trace := NewTrace("x", "hysteria2")
	trace.Fail(FailStagePunch, errors.New("realm punch timeout"))
	trace.RelayEstablished("192.0.2.9:3478")
	trace.HandshakeDone()
	summary := trace.summarize()
	if summary.FailStage != FailStagePunch {
		t.Errorf("fail_stage = %q, want punch", summary.FailStage)
	}
	if summary.FinalFailStage != "" || summary.FinalErrorCode != "" {
		t.Errorf("final = %q/%q, want empty", summary.FinalFailStage, summary.FinalErrorCode)
	}
	if summary.HandshakeResult != "ok" || summary.HandshakePath != "relay" || summary.Path != PathRelay {
		t.Errorf("handshake %q via %q, path %q; want ok via relay, path relay", summary.HandshakeResult, summary.HandshakePath, summary.Path)
	}
}

// 直连打洞成功、握手失败:两个阶段都是 handshake,握手路径是打洞的地址族。
func TestTraceDirectHandshakeFailure(t *testing.T) {
	trace := NewTrace("x", "hysteria2")
	trace.PunchDone(squic.PunchResult{}, "v4", "")
	trace.Fail(FailStageHandshake, errors.New("timeout: handshake did not complete in time"))
	summary := trace.summarize()
	if summary.FailStage != FailStageHandshake || summary.FinalFailStage != FailStageHandshake {
		t.Errorf("fail_stage / final = %q / %q, want handshake / handshake", summary.FailStage, summary.FinalFailStage)
	}
	if summary.HandshakeResult != "fail" || summary.HandshakePath != "v4" {
		t.Errorf("handshake = %q via %q, want fail via v4", summary.HandshakeResult, summary.HandshakePath)
	}
}

// prev_nonce / relay_fallback 进完整 Trace 和摘要的 JSON;先记的回退原因生效。
func TestTraceRelayFallbackAndPrevNonceJSON(t *testing.T) {
	var prev squic.PunchMetadata
	for i := range prev.Nonce {
		prev.Nonce[i] = byte(i + 1)
	}
	trace := NewTrace("x", "hysteria2")
	trace.SetRelayFallback(RelayFallbackHandshakeFailed)
	trace.SetRelayFallback(RelayFallbackPunchFailed)
	trace.SetPrevNonce(prev)
	want := hex.EncodeToString(prev.Nonce[:])

	out := decodeTrace(t, trace)
	if out["relay_fallback"] != RelayFallbackHandshakeFailed || out["prev_nonce"] != want {
		t.Errorf("trace json relay_fallback=%v prev_nonce=%v", out["relay_fallback"], out["prev_nonce"])
	}
	raw, err := json.Marshal(trace.summarize())
	if err != nil {
		t.Fatal(err)
	}
	var summary map[string]any
	if err := json.Unmarshal(raw, &summary); err != nil {
		t.Fatal(err)
	}
	if summary["relay_fallback"] != RelayFallbackHandshakeFailed || summary["prev_nonce"] != want {
		t.Errorf("summary json relay_fallback=%v prev_nonce=%v", summary["relay_fallback"], summary["prev_nonce"])
	}
	for _, key := range []string{"final_fail_stage", "final_error_code", "handshake_result", "handshake_path"} {
		if _, ok := summary[key]; ok {
			t.Errorf("summary has %q for an attempt that never failed or handshook", key)
		}
	}
}
