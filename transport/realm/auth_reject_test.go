package realm_test

// auth_reject_test.go —— 五协议路径（PunchTraced）的会合面 401/403 上报与冷却
// （施工单 K1/K3）：出站 tag 经 ctx 带到上报里；冷却期内不开 socket、不做 STUN、不发 /connect。

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/protocol/realmtest"
	"github.com/sagernet/sing-box/transport/realm"
	squic "github.com/sagernet/sing-quic/hysteria2/realm"
)

func TestPunchTracedRendezvousAuthReject(t *testing.T) {
	if testing.Short() {
		t.Skip("needs local STUN")
	}
	var connects atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/connect") {
			connects.Add(1)
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"account_inactive","message":"account inactive"}`))
	}))
	defer server.Close()

	var mu sync.Mutex
	var events []squic.AuthRejectEvent
	squic.SetAuthRejectHandler(func(event squic.AuthRejectEvent) {
		mu.Lock()
		events = append(events, event)
		mu.Unlock()
	})
	defer squic.SetAuthRejectHandler(nil)

	stun := realmtest.STUN(t)
	cfg := realm.Config{
		ServerURL:   server.URL,
		Token:       "otk1.five-protocol-test-token",
		STUNServers: []string{stun.String()},
		Resolver:    realmtest.Resolver,
		HTTPClient:  server.Client(),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ctx = realm.ContextWithOutboundTag(ctx, "residential-backup")

	first := realm.NewTrace("egress-x", "trojan")
	_, err := realm.PunchTraced(ctx, cfg, "egress-x", first)
	if err == nil || !strings.Contains(err.Error(), "control 403/account_inactive") {
		t.Fatalf("err = %v", err)
	}
	if first.FailStage != realm.FailStageRendezvous {
		t.Fatalf("fail_stage = %q", first.FailStage)
	}
	second := realm.NewTrace("egress-x", "trojan")
	_, err2 := realm.PunchTraced(ctx, cfg, "egress-x", second)
	if err2 == nil || err2.Error() != err.Error() {
		t.Fatalf("冷却期内错误原文应一致：%v vs %v", err2, err)
	}
	if second.FailStage != realm.FailStageRendezvous || second.Stages.STUNMs != nil {
		t.Fatalf("冷却期内应在 STUN 前短路：fail_stage=%q stun_ms=%v", second.FailStage, second.Stages.STUNMs)
	}
	if n := connects.Load(); n != 1 {
		t.Fatalf("connects = %d, want 1", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) != 1 || events[0].OutboundTag != "residential-backup" || events[0].Status != 403 ||
		events[0].Error != "account_inactive" || events[0].Source != "rendezvous" || events[0].RealmID != "egress-x" {
		t.Fatalf("events = %+v", events)
	}
}
