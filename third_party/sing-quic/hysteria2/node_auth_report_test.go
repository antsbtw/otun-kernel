package hysteria2

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/sagernet/sing-quic/hysteria2/realm"
	E "github.com/sagernet/sing/common/exceptions"
)

// 施工单用例 7：hy2 节点 AuthError → 回调 source=node_auth；AuthError.Error() 原文不变。
// 会合面 StatusError（如 404 realm_not_found）不是节点认证失败，不报。
func TestReportNodeAuthRejected(t *testing.T) {
	var events []realm.AuthRejectEvent
	realm.SetAuthRejectHandler(func(event realm.AuthRejectEvent) { events = append(events, event) })
	t.Cleanup(func() { realm.SetAuthRejectHandler(nil) })

	token := "otk1.node-auth-test-token-" + t.Name()
	c := &Client{realmOptions: &realm.Options{Token: token, RealmID: "egress-nj-01-hy2", OutboundTag: "residential-primary"}}

	authErr := &AuthError{StatusCode: 404}
	c.reportNodeAuthRejected(E.Cause(authErr, "realm handshake"))
	// 同一张 token + tag 冷却期内只报一次。
	c.reportNodeAuthRejected(authErr)
	// 会合面错误、普通错误不报。
	c.reportNodeAuthRejected(E.Cause(&realm.StatusError{StatusCode: 404, ErrorCode: "realm_not_found"}, "connect"))
	c.reportNodeAuthRejected(errors.New("timeout"))
	// 非 realm 客户端不报。
	(&Client{}).reportNodeAuthRejected(authErr)

	if len(events) != 1 {
		t.Fatalf("回调次数 = %d, want 1: %+v", len(events), events)
	}
	sum := sha256.Sum256([]byte(token))
	want := realm.AuthRejectEvent{
		Source:      "node_auth",
		RealmID:     "egress-nj-01-hy2",
		OutboundTag: "residential-primary",
		Status:      404,
		Message:     "authentication failed, status code: 404",
		TokenFP:     hex.EncodeToString(sum[:])[:8],
	}
	if events[0] != want {
		t.Fatalf("event = %+v, want %+v", events[0], want)
	}
	if authErr.Error() != "authentication failed, status code: 404" {
		t.Fatalf("AuthError 原文被改：%q", authErr.Error())
	}
	if strings.Contains(events[0].Message, token) {
		t.Fatal("token 原文泄漏")
	}
}
