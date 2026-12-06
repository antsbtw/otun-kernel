package realm

// probe_errcode_test.go —— 归类一致性回归。
//
// 🔴 本文件守的是本轮的立身之本：**同一种失败，六协议必须归成同一个 error_code**。
// （K6 2026-11-19：会合面失败与节点失败拆成不同码，见 TestClassify404SplitsRendezvousFromNode。）
// 2026-07-30 T5 实测发现原版只认 hy2 的 404 措辞，五协议的 404 被归成 unknown ——
// 面板上会显示成两类问题，而实际是一类（节点没分配给这个账号）。

import (
	"testing"

	"github.com/sagernet/sing-quic/hysteria2"
	squic "github.com/sagernet/sing-quic/hysteria2/realm"
	E "github.com/sagernet/sing/common/exceptions"
)

// TestClassify404SplitsRendezvousFromNode：施工单 K6 起，会合面 404（节点没注册，节点故障）
// 和 hy2 节点认证 404（账号没分配到这个节点）**刻意**归成两个码 —— 前者交主备切换，
// 后者走账号流程，混在一起 App 和遥测都分不开。
// 同一种失败在两条路径上仍归同一码：会合面 404 不论来自 hy2 还是五协议都是 StatusError。
func TestClassify404SplitsRendezvousFromNode(t *testing.T) {
	nodeErr := E.Cause(&hysteria2.AuthError{StatusCode: 404}, "realm handshake")
	rendezvousErr := E.Cause(&squic.StatusError{
		StatusCode: 404,
		ErrorCode:  "realm_not_found",
		Message:    "realm not registered",
	}, "connect")
	if got := classifyError(nodeErr); got != ErrCodeNotAssigned {
		t.Errorf("hy2 节点 AuthError 404 归类 = %q, want %q", got, ErrCodeNotAssigned)
	}
	if got := classifyError(rendezvousErr); got != ErrCodeRendezvousNotFound {
		t.Errorf("会合面 404 归类 = %q, want %q（原文：%s）", got, ErrCodeRendezvousNotFound, rendezvousErr)
	}
	// AuthError 原文不准改（Windows 按子串识别）。
	if msg := (&hysteria2.AuthError{StatusCode: 404}).Error(); msg != "authentication failed, status code: 404" {
		t.Errorf("AuthError.Error() = %q, 原文被改了", msg)
	}
	// 扁平化后的节点措辞仍走兜底，结果一致。
	if got := classifyError(E.New("authentication failed, status code: 404")); got != ErrCodeNotAssigned {
		t.Errorf("扁平化 hy2 404 归类 = %q, want %q", got, ErrCodeNotAssigned)
	}
	if got := classifyError(E.Cause(&hysteria2.AuthError{StatusCode: 401}, "x")); got != ErrCodeAuthFailure {
		t.Errorf("hy2 节点 AuthError 401 归类 = %q, want %q", got, ErrCodeAuthFailure)
	}
}

// TestClassifyStatusErrorByType 验证类型判断优先于措辞匹配。
func TestClassifyStatusErrorByType(t *testing.T) {
	cases := []struct {
		status int
		want   string
	}{
		{404, ErrCodeRendezvousNotFound},
		{401, ErrCodeRendezvousAuthRejected},
		{403, ErrCodeRendezvousAuthRejected},
		{503, ErrCodeRendezvousRateLimited},
		{500, ErrCodeHTTPStatus},
		{502, ErrCodeHTTPStatus},
	}
	for _, tc := range cases {
		err := E.Cause(&squic.StatusError{StatusCode: tc.status, ErrorCode: "x"}, "connect")
		if got := classifyError(err); got != tc.want {
			t.Errorf("StatusCode=%d 归类 = %q, want %q", tc.status, got, tc.want)
		}
	}
}

// TestClassifyFlattenedControlWording 兜底路径：错误被扁平化成纯字符串后仍能归对。
func TestClassifyFlattenedControlWording(t *testing.T) {
	cases := []struct {
		msg  string
		want string
	}{
		{"connect: control 404/realm_not_found: realm not registered", ErrCodeRendezvousNotFound},
		{"connect: control 401/invalid_token: bad token", ErrCodeRendezvousAuthRejected},
		{"connect: control 403/account_inactive: account inactive", ErrCodeRendezvousAuthRejected},
		{"connect: control 503/rate_limited", ErrCodeRendezvousRateLimited},
	}
	for _, tc := range cases {
		if got := classifyError(E.New(tc.msg)); got != tc.want {
			t.Errorf("扁平化 %q 归类 = %q, want %q", tc.msg, got, tc.want)
		}
	}
}

func TestClassifyPunchUnconfirmed(t *testing.T) {
	err := E.Cause(E.New("punch unconfirmed: received peer hello but no ack within 1.5s"), "punch v4")
	if got := classifyError(err); got != ErrCodeUnconfirmed {
		t.Errorf("punch unconfirmed 归类 = %q, want %q", got, ErrCodeUnconfirmed)
	}
}

// TestClassifyLocalBlockNotAuth:本机防火墙拦出站不能归成鉴权失败(issue #12,12-06 Windows 实测)。
func TestClassifyLocalBlockNotAuth(t *testing.T) {
	for _, msg := range []string{
		"connect rendezvous: dial tcp 192.0.2.1:9443: connectex: An attempt was made to access a socket in a way forbidden by its access permissions.",
		"dial tcp 192.0.2.1:9443: connect: permission denied",
		"dial udp 192.0.2.1:3478: sendto: operation not permitted",
	} {
		if got := classifyError(E.New(msg)); got != ErrCodeConnectionRefused {
			t.Errorf("classifyError(%q) = %q, want %q", msg, got, ErrCodeConnectionRefused)
		}
	}
	// 真正的鉴权措辞不受影响。
	if got := classifyError(E.New("rendezvous: forbidden")); got != ErrCodeAuthFailure {
		t.Errorf("plain forbidden = %q, want %q", got, ErrCodeAuthFailure)
	}
}
