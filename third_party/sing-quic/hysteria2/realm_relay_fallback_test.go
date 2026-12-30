package hysteria2

import (
	"net/netip"
	"testing"
	"time"
)

func TestRelayFallbackPrefersRelayAfterThreshold(t *testing.T) {
	var s relayFallbackState
	now := time.Now()
	if failures := s.handshakeFailed(now); failures != 1 {
		t.Fatalf("failures = %d, want 1", failures)
	}
	if _, prefer := s.preferRelay(now); prefer {
		t.Fatal("prefer relay after a single failure")
	}
	if failures := s.handshakeFailed(now); failures != relayPreferThreshold {
		t.Fatalf("failures = %d, want %d", failures, relayPreferThreshold)
	}
	if failures, prefer := s.preferRelay(now.Add(relayPreferBackoff - time.Second)); !prefer || failures != 2 {
		t.Fatalf("preferRelay = (%d, %v), want (2, true)", failures, prefer)
	}
	if _, prefer := s.preferRelay(now.Add(relayPreferBackoff)); prefer {
		t.Fatal("still prefer relay after backoff expired; direct must be retried")
	}
}

// 偏好期到期后重试直连又失败：下一档翻倍，封顶 relayPreferMaxBackoff。
func TestRelayFallbackBackoffDoublesAndCaps(t *testing.T) {
	var s relayFallbackState
	now := time.Now()
	s.handshakeFailed(now)
	want := relayPreferBackoff
	for i := 0; i < 8; i++ {
		s.handshakeFailed(now)
		if s.backoff != want {
			t.Fatalf("round %d: backoff = %v, want %v", i, s.backoff, want)
		}
		if _, prefer := s.preferRelay(now.Add(want - time.Millisecond)); !prefer {
			t.Fatalf("round %d: not preferring relay inside backoff", i)
		}
		want = min(want*2, relayPreferMaxBackoff)
	}
	if s.backoff != relayPreferMaxBackoff {
		t.Fatalf("backoff = %v, want cap %v", s.backoff, relayPreferMaxBackoff)
	}
}

func TestRelayFallbackDirectSuccessResets(t *testing.T) {
	var s relayFallbackState
	now := time.Now()
	if s.handshakeSucceeded() {
		t.Fatal("reported switch back from relay without ever preferring relay")
	}
	s.handshakeFailed(now)
	if s.handshakeSucceeded() {
		t.Fatal("reported switch back from relay below threshold")
	}
	s.handshakeFailed(now)
	s.handshakeFailed(now)
	if !s.handshakeSucceeded() {
		t.Fatal("direct success after relay preference not reported as switch back")
	}
	if failures, prefer := s.preferRelay(now); prefer || failures != 0 {
		t.Fatalf("after reset preferRelay = (%d, %v), want (0, false)", failures, prefer)
	}
	// 清零后重新计数：再失败一次不应立刻进入偏好期，退避也从头开始。
	s.handshakeFailed(now)
	if _, prefer := s.preferRelay(now); prefer {
		t.Fatal("prefer relay after a single failure following reset")
	}
	s.handshakeFailed(now)
	if s.backoff != relayPreferBackoff {
		t.Fatalf("backoff after reset = %v, want %v", s.backoff, relayPreferBackoff)
	}
}

// KR2:中继上握手失败 → 这台中继避开 relayAvoidDuration、立刻进中继偏好期;不动直连连败数。
func TestRelayHandshakeFailedAvoidsRelayAndPrefersRelay(t *testing.T) {
	var s relayFallbackState
	now := time.Now()
	a := netip.MustParseAddrPort("192.0.2.1:3478")
	b := netip.MustParseAddrPort("192.0.2.2:3478")
	relays := []netip.AddrPort{a, b}

	s.relayHandshakeFailed(now, a)
	if failures, prefer := s.preferRelay(now); !prefer || failures != 0 {
		t.Fatalf("preferRelay = (%d, %v), want (0, true)", failures, prefer)
	}
	if usable := s.usableRelays(now, relays); len(usable) != 1 || usable[0] != b {
		t.Fatalf("usable = %v, want [%v]", usable, b)
	}
	s.relayHandshakeFailed(now, b)
	if usable := s.usableRelays(now, relays); usable != nil {
		t.Fatalf("usable = %v, want nil when every relay failed", usable)
	}
	// 到期后重新可用。
	if usable := s.usableRelays(now.Add(relayAvoidDuration), relays); len(usable) != 2 {
		t.Fatalf("usable after expiry = %v, want both", usable)
	}
	if _, prefer := s.preferRelay(now.Add(relayPreferBackoff)); prefer {
		t.Fatal("still preferring relay after the backoff expired")
	}
}

// 中继失败不缩短已有的偏好期,也不让它翻倍(翻倍只由直连连败驱动)。
func TestRelayHandshakeFailedKeepsLongerBackoff(t *testing.T) {
	var s relayFallbackState
	now := time.Now()
	s.handshakeFailed(now)
	s.handshakeFailed(now)
	s.handshakeFailed(now) // backoff 2 min
	until := s.until
	s.relayHandshakeFailed(now, netip.MustParseAddrPort("192.0.2.1:3478"))
	if s.until.Before(until) {
		t.Fatalf("until moved back from %v to %v", until, s.until)
	}
	if s.backoff != 2*relayPreferBackoff {
		t.Fatalf("backoff = %v, want %v", s.backoff, 2*relayPreferBackoff)
	}
}

func TestRelaySucceededClearsMark(t *testing.T) {
	var s relayFallbackState
	now := time.Now()
	a := netip.MustParseAddrPort("192.0.2.1:3478")
	s.relayHandshakeFailed(now, a)
	s.relaySucceeded(a)
	if usable := s.usableRelays(now, []netip.AddrPort{a}); len(usable) != 1 {
		t.Fatalf("usable = %v, want [%v]", usable, a)
	}
}
