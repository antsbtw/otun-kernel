package realm

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func connectUngated(client *ControlClient, tag, realmID string) error {
	ctx := ContextWithOutboundTag(context.Background(), tag)
	metadata, _ := GeneratePunchMetadata()
	_, err := client.ConnectWithoutRateLimitGate(ctx, realmID, []netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:1000")}, metadata)
	return err
}

// 不套 503 退避:收到 503 照样返回,紧接着再发也真的发出去,且不给 Connect 留下退避期。
func TestConnectWithoutRateLimitGateSkipsBackoff(t *testing.T) {
	setup(t, nil)
	f := newFakeRendezvous(t, 503, `{"error":"rate_limited"}`)
	client := newTestClient(t, f, testToken, nil)

	for i := 0; i < 3; i++ {
		err := connectUngated(client, "ss", "egress-x-ss")
		if !IsRateLimited(err) {
			t.Fatalf("第 %d 次:应原样返回 503,得到 %v", i, err)
		}
	}
	if got := f.connects.Load(); got != 3 {
		t.Fatalf("应发出 3 次,实际 %d", got)
	}
	if err := client.ConnectCooldown("egress-x-ss"); err != nil {
		t.Fatalf("不应留下退避期:%v", err)
	}
}

// 401 冷却对两条路径都生效。
func TestConnectWithoutRateLimitGateKeepsAuthCooldown(t *testing.T) {
	setup(t, nil)
	f := newFakeRendezvous(t, 401, `{"error":"unauthorized"}`)
	client := newTestClient(t, f, testToken, nil)

	first := connectUngated(client, "ss", "egress-x-ss")
	if first == nil {
		t.Fatal("应失败")
	}
	if client.AuthCooldown() == nil {
		t.Fatal("AuthCooldown 应报冷却")
	}
	if again := connectUngated(client, "ss", "egress-x-ss"); again != first {
		t.Fatal("冷却期内应返回同一错误")
	}
	if got := f.connects.Load(); got != 1 {
		t.Fatalf("冷却期内不应再发,实际 %d 次", got)
	}
}

// AuthCooldown 不看 503 退避。
func TestAuthCooldownIgnoresRateLimit(t *testing.T) {
	setup(t, nil)
	f := newFakeRendezvous(t, 503, `{"error":"rate_limited"}`)
	client := newTestClient(t, f, testToken, nil)
	_ = doConnect(client, "a") // 走 Connect,记下退避期
	if client.ConnectCooldown("egress-nj-01-hy2") == nil {
		t.Fatal("前提:Connect 路径应有退避期")
	}
	if err := client.AuthCooldown(); err != nil {
		t.Fatalf("AuthCooldown 不应报 503 退避:%v", err)
	}
}

// 计数:真正发出的才算,按出站 tag + realm_id 分;ResetConnectGuard 不清。
func TestConnectStats(t *testing.T) {
	clock := setup(t, nil)
	f := newFakeRendezvous(t, 503, `{"error":"rate_limited"}`)
	client := newTestClient(t, f, testToken, nil)

	find := func(tag, realmID string) ConnectStat {
		for _, stat := range ConnectStats() {
			if stat.OutboundTag == tag && stat.RealmID == realmID {
				return stat
			}
		}
		return ConnectStat{}
	}
	base := find("stats-a", "egress-nj-01-hy2")
	_ = doConnect(client, "stats-a") // 503,发出
	_ = doConnect(client, "stats-a") // 退避期内,没发出
	clock.Advance(time.Second)
	f.set(200, "")
	_ = doConnect(client, "stats-a") // 成功
	_ = connectUngated(client, "stats-b", "egress-x-ss")
	ResetConnectGuard()

	a := find("stats-a", "egress-nj-01-hy2")
	if a.RendezvousRequests-base.RendezvousRequests != 2 || a.RendezvousRateLimited-base.RendezvousRateLimited != 1 {
		t.Fatalf("stats-a 应为 2 次 / 1 次 503,得到 %+v(基线 %+v)", a, base)
	}
	if b := find("stats-b", "egress-x-ss"); b.RendezvousRequests < 1 || b.RendezvousRateLimited != 0 {
		t.Fatalf("stats-b 计数不对:%+v", b)
	}
}
