package realm

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// otun-kernel 合入 #76 后的客户端口径:DiscoverCounted 的回应数(判 nat_type 用)。
// 两台同族服务器都在 0.5 s 最短窗口内回 → 仍计 2 个回应,锥形 NAT 照样判得出。
func TestDiscoverCountedKeepsSecondResponseWithinMinWindow(t *testing.T) {
	productionSTUNTiming(t)
	fast := startSTUNServer(t, stunServerOpts{network: "udp4"})
	slow := startSTUNServer(t, stunServerOpts{network: "udp4", delay: 400 * time.Millisecond})
	conn := listenClient(t, "udp4")
	start := time.Now()
	addresses, responses, err := DiscoverCounted(context.Background(), conn, []netip.AddrPort{fast.addr, slow.addr})
	if err != nil {
		t.Fatal(err)
	}
	if responses != 2 {
		t.Fatalf("responses = %d, want 2 (second answer at 400ms is inside the 500ms window)", responses)
	}
	if got := GuessNATType([]STUNFamilyResult{{Addresses: addresses, Responses: responses}}); got != "cone" {
		t.Fatalf("nat type = %q, want cone", got)
	}
	if elapsed := time.Since(start); elapsed > 900*time.Millisecond {
		t.Fatalf("took %v, want about 0.5–0.8s", elapsed)
	}
}

// 第二台超过最短窗口才回:按 #76 的取舍不再等它,只剩 1 个回应 → nat_type 判不了(空串),
// 但 0.5–0.8 s 就返回,不再等满 6.5 s。
func TestDiscoverCountedDropsLateSecondResponse(t *testing.T) {
	productionSTUNTiming(t)
	fast := startSTUNServer(t, stunServerOpts{network: "udp4"})
	late := startSTUNServer(t, stunServerOpts{network: "udp4", delay: 1500 * time.Millisecond})
	conn := listenClient(t, "udp4")
	start := time.Now()
	addresses, responses, err := DiscoverCounted(context.Background(), conn, []netip.AddrPort{fast.addr, late.addr})
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 900*time.Millisecond {
		t.Fatalf("took %v, want about 0.5–0.8s", elapsed)
	}
	if responses != 1 {
		t.Fatalf("responses = %d, want 1", responses)
	}
	if got := GuessNATType([]STUNFamilyResult{{Addresses: addresses, Responses: responses}}); got != "" {
		t.Fatalf("nat type = %q, want empty (undecided)", got)
	}
}
