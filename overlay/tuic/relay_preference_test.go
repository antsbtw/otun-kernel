package tuic

import (
	"errors"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
)

func TestRelayPreference(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	p := newRelayPreference(nil)
	p.now = func() time.Time { return now }
	timeout := &quic.IdleTimeoutError{}

	// 一次直连握手超时:还不改走中继。
	p.punched(false)
	p.handshakeDone(timeout)
	if p.preferRelay() {
		t.Fatal("one failure must not prefer relay")
	}
	// 第二次:进入偏好期 1 分钟。
	p.punched(false)
	p.handshakeDone(timeout)
	if !p.preferRelay() {
		t.Fatal("two consecutive failures must prefer relay")
	}
	now = now.Add(relayPreferBackoff + time.Second)
	if p.preferRelay() {
		t.Fatal("preference must expire after backoff")
	}
	// 到期后再试直连又失败:翻倍到 2 分钟。
	p.punched(false)
	p.handshakeDone(timeout)
	if p.backoff != 2*relayPreferBackoff || !p.preferRelay() {
		t.Fatalf("backoff must double: %v", p.backoff)
	}
	// 中继上握手成功不清零。
	p.punched(true)
	p.handshakeDone(nil)
	if !p.preferRelay() {
		t.Fatal("relay success must not clear preference")
	}
	// 中继上握手超时不计数。
	failures := p.failures
	p.handshakeDone(timeout)
	if p.failures != failures {
		t.Fatal("relay failure must not count")
	}
	// 直连握手成功清零。
	p.punched(false)
	p.handshakeDone(nil)
	if p.preferRelay() || p.failures != 0 || p.backoff != 0 {
		t.Fatalf("direct success must clear: %+v", p)
	}
	// 非超时错误(如证书)不计数。
	p.punched(false)
	p.handshakeDone(errors.New("tls: bad certificate"))
	if p.failures != 0 {
		t.Fatal("non-timeout error must not count")
	}
}

func TestRelayPreferenceBackoffCap(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	p := newRelayPreference(nil)
	p.now = func() time.Time { return now }
	for i := 0; i < 20; i++ {
		p.punched(false)
		p.handshakeDone(&quic.HandshakeTimeoutError{})
	}
	if p.backoff != relayPreferMaxBackoff {
		t.Fatalf("backoff must cap at %v, got %v", relayPreferMaxBackoff, p.backoff)
	}
}
