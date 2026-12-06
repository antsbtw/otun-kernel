package tuic_test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/realmtest"
	"github.com/sagernet/sing-box/protocol/tuic"
	"github.com/sagernet/sing-box/transport/realm"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	tuicnode "github.com/antsbtw/otun-s/node/tuicnode"
)

// TestTUICRealmQualityEvents 在回环 realm 上走一遍住宅面 TUIC(服务质量对齐 v0.3):
//   - 建连摘要带 path / path_family / outbound / 分阶段耗时;
//   - 出站关闭时出一条 conn_quality 事件(inner_protocol=tuic,path 与摘要一致),
//     而且在 Close 返回前就已送达(进程模式下 Close 后进程即退出)。
func TestTUICRealmQualityEvents(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping network integration test in -short")
	}
	var access sync.Mutex
	var summaries []realm.Summary
	var events []string
	realm.SetSummarySink(func(s realm.Summary) {
		access.Lock()
		summaries = append(summaries, s)
		access.Unlock()
	})
	realm.SetEventSink(func(e string) {
		access.Lock()
		events = append(events, e)
		access.Unlock()
	})
	t.Cleanup(func() {
		realm.SetSummarySink(nil)
		realm.SetEventSink(nil)
	})

	const token = "kernel-tuic-q-token"
	const realmID = "kernel-tuic-q"
	uuid := [16]byte{0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	const uuidStr = "deadbeef-0102-0304-0506-0708090a0b0c"
	const password = "kernel-tuic-pw"

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	target := realmtest.EchoTarget(t)
	stun := realmtest.STUN(t)
	rvURL, engine := realmtest.Rendezvous(t, token)
	certPEM, keyPEM := realmtest.SelfSignedCert(t, "iptv.local")
	node, err := tuicnode.New(tuicnode.Options{
		ServerURL: rvURL, Token: token, RealmID: realmID,
		STUNServers: []string{stun.String()}, Resolver: realmtest.Resolver,
		HTTPClient: &http.Client{},
		TLSConfig:  realmtest.NodeServerTLS(t, ctx, certPEM, keyPEM),
		UUID:       uuid, Password: password,
		Logger: realmtest.Logger(),
	})
	if err != nil {
		t.Fatalf("new tuicnode: %v", err)
	}
	nodeUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("node udp: %v", err)
	}
	if err := node.Start(ctx, nodeUDP); err != nil {
		t.Fatalf("node start: %v", err)
	}
	t.Cleanup(func() { _ = node.Close() })
	realmtest.WaitRegistered(t, engine, realmID, 8*time.Second)

	ob, err := tuic.NewOutbound(realmtest.ServicesContext(ctx), nil, realmtest.Logger(), "tuic-q-out", option.TUICOutboundOptions{
		UUID:     uuidStr,
		Password: password,
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{
				Enabled: true, ServerName: "iptv.local", Insecure: true,
				ALPN: badoption.Listable[string]{"h3"},
			},
		},
		Realm: &option.RealmOptions{
			ServerURL: rvURL, Token: token, RealmID: realmID,
			STUNServers: badoption.Listable[string]{stun.String()},
		},
	})
	if err != nil {
		t.Fatalf("NewOutbound: %v", err)
	}
	conn, err := ob.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(target.String()))
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "PING" {
		t.Fatalf("round-trip got %q err %v", got, err)
	}
	conn.Close()

	// App 复位(issue #12):本条连接以 app_reset 结束,之后仍能重新打洞、照常收发。
	resetter, ok := ob.(adapter.RealmResetter)
	if !ok || !resetter.ResetRealm() {
		t.Fatal("tuic realm outbound must implement RealmResetter")
	}
	access.Lock()
	var resetReason any
	for _, e := range events {
		if strings.Contains(e, `"kind":"conn_quality"`) {
			var ev map[string]any
			_ = json.Unmarshal([]byte(e), &ev)
			resetReason = ev["close_reason"]
		}
	}
	access.Unlock()
	if resetReason != "app_reset" {
		t.Fatalf("after ResetRealm close_reason = %v, want app_reset", resetReason)
	}
	conn, err = ob.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(target.String()))
	if err != nil {
		t.Fatalf("DialContext after reset: %v", err)
	}
	if _, err := conn.Write([]byte("pong")); err != nil {
		t.Fatalf("write after reset: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "PONG" {
		t.Fatalf("round-trip after reset got %q err %v", got, err)
	}
	conn.Close()
	// overlay 关闭时会对已被 QUIC 关掉的打洞 socket 再关一次,返回 use of closed —— 既有行为,与本测无关。
	if err := common.Close(ob); err != nil {
		t.Logf("close outbound (pre-existing double close): %v", err)
	}

	access.Lock()
	defer access.Unlock()
	if len(summaries) == 0 {
		t.Fatal("no attempt summary")
	}
	summary := summaries[len(summaries)-1]
	if summary.Path == "" || summary.PathFamily == "" || summary.Outbound != "tuic-q-out" {
		t.Fatalf("summary path/outbound: %+v", summary)
	}
	if summary.STUNMs == nil || summary.RendezvousMs == nil || summary.PunchMs == nil {
		t.Fatalf("summary stage timings missing: %+v", summary)
	}
	var quality map[string]any
	for _, e := range events {
		if strings.Contains(e, `"kind":"conn_quality"`) {
			if err := json.Unmarshal([]byte(e), &quality); err != nil {
				t.Fatal(err)
			}
		}
	}
	if quality == nil {
		t.Fatalf("no conn_quality event before Close returned; events: %v", events)
	}
	if quality["inner_protocol"] != "tuic" || quality["outbound"] != "tuic-q-out" || quality["realm_id"] != realmID {
		t.Fatalf("quality event: %v", quality)
	}
	if quality["path"] != summary.Path || quality["path_family"] != summary.PathFamily {
		t.Fatalf("event path %v/%v != summary %s/%s", quality["path"], quality["path_family"], summary.Path, summary.PathFamily)
	}
	if quality["close_reason"] != "closed" {
		t.Errorf("close_reason = %v", quality["close_reason"])
	}
	t.Logf("summary path=%s/%s, event=%v", summary.Path, summary.PathFamily, quality)
}
