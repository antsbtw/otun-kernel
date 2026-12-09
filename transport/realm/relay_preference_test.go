package realm

import (
	"context"
	"errors"
	"testing"
	"time"
)

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func newTestPreference() (*RelayPreference, *time.Time) {
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	p := NewRelayPreference(nil, "test")
	p.now = func() time.Time { return now }
	return p, &now
}

func TestRelayPreferenceThreshold(t *testing.T) {
	p, _ := newTestPreference()
	for i := 0; i < relayPreferThreshold-1; i++ {
		p.record(true, nil)
		if p.preferRelay() {
			t.Fatalf("第 %d 次失败就进了偏好期", i+1)
		}
	}
	p.record(true, nil)
	if !p.preferRelay() {
		t.Fatal("连败到阈值应进偏好期")
	}
}

func TestRelayPreferenceBackoffDoublesAndCaps(t *testing.T) {
	p, now := newTestPreference()
	for i := 0; i < relayPreferThreshold; i++ {
		p.record(true, nil)
	}
	want := relayPreferBackoff
	for i := 0; i < 6; i++ {
		if p.backoff != want {
			t.Fatalf("第 %d 轮偏好期 %v,应为 %v", i, p.backoff, want)
		}
		*now = p.until
		if p.preferRelay() {
			t.Fatal("到期后应先试打洞")
		}
		p.record(true, nil)
		want = min(want*2, relayPreferMaxBackoff)
	}
}

// 并发建连一起报失败,偏好期内不叠加翻倍。
func TestRelayPreferenceBurstDoesNotStack(t *testing.T) {
	p, _ := newTestPreference()
	for i := 0; i < 20; i++ {
		p.record(true, nil)
	}
	if p.backoff != relayPreferBackoff {
		t.Fatalf("偏好期内叠加了:%v", p.backoff)
	}
}

func TestRelayPreferenceDirectSuccessClears(t *testing.T) {
	p, _ := newTestPreference()
	p.record(true, nil)
	p.record(true, nil)
	p.record(false, nil)
	p.record(true, nil)
	if p.preferRelay() || p.failures != 1 {
		t.Fatalf("直连成功应清零:failures=%d", p.failures)
	}
}

func TestRelayPreferenceHandshakeErrors(t *testing.T) {
	p, _ := newTestPreference()
	p.record(false, errors.New("x509: certificate signed by unknown authority"))
	if p.failures != 0 {
		t.Fatal("非超时的握手失败不计数")
	}
	p.record(false, timeoutErr{})
	p.record(false, context.DeadlineExceeded)
	if p.failures != 2 {
		t.Fatalf("超时应计数:failures=%d", p.failures)
	}
}

func TestRelayPreferenceReset(t *testing.T) {
	p, _ := newTestPreference()
	for i := 0; i < relayPreferThreshold; i++ {
		p.record(true, nil)
	}
	p.Reset()
	if p.preferRelay() || p.failures != 0 || p.backoff != 0 {
		t.Fatal("Reset 应清零")
	}
	var nilPref *RelayPreference
	nilPref.Reset() // nil 安全
}
