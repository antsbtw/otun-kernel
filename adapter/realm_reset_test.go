package adapter_test

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

type fakeOutbound struct {
	adapter.Outbound
	tag   string
	realm bool
	reset int
}

func (o *fakeOutbound) Tag() string { return o.tag }

func (o *fakeOutbound) ResetRealm() bool {
	if !o.realm {
		return false
	}
	o.reset++
	return true
}

type fakeManager struct {
	adapter.OutboundManager
	outbounds []adapter.Outbound
}

func (m *fakeManager) Outbounds() []adapter.Outbound { return m.outbounds }

func TestResetRealmOutbounds(t *testing.T) {
	primary := &fakeOutbound{tag: "proxy-primary", realm: true}
	backup := &fakeOutbound{tag: "proxy-backup", realm: true}
	basic := &fakeOutbound{tag: "basic", realm: false}
	manager := &fakeManager{outbounds: []adapter.Outbound{primary, backup, basic}}

	if n := adapter.ResetRealmOutbounds(manager, ""); n != 2 {
		t.Fatalf("reset all: got %d want 2", n)
	}
	if n := adapter.ResetRealmOutbounds(manager, "proxy-backup"); n != 1 || backup.reset != 2 || primary.reset != 1 {
		t.Fatalf("reset by tag: n=%d primary=%d backup=%d", n, primary.reset, backup.reset)
	}
	if n := adapter.ResetRealmOutbounds(manager, "basic"); n != 0 {
		t.Fatalf("non-realm outbound must not count: %d", n)
	}
	if n := adapter.ResetRealmOutbounds(nil, ""); n != 0 {
		t.Fatalf("nil manager: %d", n)
	}
}
