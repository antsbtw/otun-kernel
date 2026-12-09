package realm

// connect_guard.go —— 客户端 /connect 的鉴权失败上报、按 token 冷却、503 退避。
//
// 规则事实源：OTun-M-realm2/doc/backend/Question/BACKEND_FINAL_2026-11-19_CONNECT_TICKET_TOKEN.md
// 第 3 节；施工单 WORKORDER_RENDEZVOUS_AUTH_REJECT_2026-11-19.md K1–K5。
//
// ★ 收口点是 ControlClient.Connect：hy2（client.go）和五协议（kernel transport/realm/punch.go）
// 都经由它发 /connect，所以两条路径一处覆盖。五协议每次拨号都新建 ControlClient，
// 冷却 / 退避状态因此放在包级，不挂在实例上。
//
// 🔴 只作用于客户端的 Connect。Register / Heartbeat / ConnectResponse / Events（egress 端）
// 不经过这里，行为与改动前逐字节一致。
//
// 🔴 token 原文只用来算 sha256，不进日志、不进事件、不当 map 键。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/logger"
)

const (
	// AuthRejectCooldown：会合面 401/403 后同一张 token 不再发 /connect 的时长；
	// 同时也是 node_auth 上报的去重窗口。
	AuthRejectCooldown = 5 * time.Minute

	rateLimitBackoffMin = time.Second
	rateLimitBackoffMax = 30 * time.Second

	// 冷却表清扫：闲置超过 guardIdleTTL 且不在冷却期、没有请求在途的条目删掉。
	// 删掉一条「已放行」的条目只意味着下次那张 token 再串行探一次，无副作用。
	guardIdleTTL       = 10 * time.Minute
	guardSweepInterval = time.Minute
)

const (
	AuthRejectSourceRendezvous = "rendezvous"
	AuthRejectSourceNodeAuth   = "node_auth"
)

// AuthRejectEvent 是交给 App 的一条鉴权失败记录（定稿 §3.1 字段 + source）。
// 字段只增不改；JSON 名就是对外契约。
type AuthRejectEvent struct {
	Source      string `json:"source"`
	RealmID     string `json:"realm_id"`
	OutboundTag string `json:"outbound_tag"`
	Status      int    `json:"status"`
	Error       string `json:"error"`
	Message     string `json:"message"`
	TokenFP     string `json:"token_fp"`
}

// AuthRejectLogFormat 是 K2 固定日志行（进程模式 / Windows 按它识别）。
// 🔴 定下后不能改；要改必须先通知三端。message 不进这一行。
const AuthRejectLogFormat = "realm: rendezvous auth rejected, status code: %d, error: %s, realm_id: %s, outbound_tag: %s, token_fp: %s"

var authRejectHandler atomic.Pointer[func(AuthRejectEvent)]

// SetAuthRejectHandler 注册鉴权失败上报出口；nil 注销。与遥测 sink 完全独立。
// handler 跑在连接路径上，必须立即返回。
func SetAuthRejectHandler(handler func(AuthRejectEvent)) {
	if handler == nil {
		authRejectHandler.Store(nil)
		return
	}
	authRejectHandler.Store(&handler)
}

// TokenFingerprint = hex(sha256(token))[:8]，小写。
func TokenFingerprint(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:4])
}

func tokenKey(token string) [sha256.Size]byte {
	return sha256.Sum256([]byte(token))
}

type outboundTagKey struct{}

// ContextWithOutboundTag 把发起拨号的出站 tag 挂进 ctx，供 Connect 上报时取用。
// 五协议的 realm.Config 是 otun-s 的类型别名，不能加字段，所以 tag 走 ctx。
func ContextWithOutboundTag(ctx context.Context, tag string) context.Context {
	if tag == "" {
		return ctx
	}
	return context.WithValue(ctx, outboundTagKey{}, tag)
}

func OutboundTagFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	tag, _ := ctx.Value(outboundTagKey{}).(string)
	return tag
}

// nowFunc 可在单测中替换以推进时钟。
var nowFunc = time.Now

// tokenGate 是一张 token 的状态。
//
// ★ admitted=false（首次使用、或刚被 401/403 拒过）时，同一张 token 只放一个请求出去探路，
// 其余并发调用等它的结果：被拒 → 直接拿同一个错误返回，不再发请求；其他结果 → 全部放行并发。
// 稳态（admitted=true）下 /connect 照旧并发，不加任何串行等待。
type tokenGate struct {
	rejectErr   error
	rejectUntil time.Time
	admitted    bool
	probe       chan struct{}
	lastUsed    time.Time
}

type rateLimitGate struct {
	err     error
	backoff time.Duration
	until   time.Time
}

type nodeAuthKey struct {
	token [sha256.Size]byte
	tag   string
}

var guard = struct {
	sync.Mutex
	tokens    map[[sha256.Size]byte]*tokenGate
	rateLimit map[string]*rateLimitGate
	nodeAuth  map[nodeAuthKey]time.Time
	lastSweep time.Time
}{
	tokens:    make(map[[sha256.Size]byte]*tokenGate),
	rateLimit: make(map[string]*rateLimitGate),
	nodeAuth:  make(map[nodeAuthKey]time.Time),
}

// sweepLocked 清掉过期条目，防止 map 随 token 轮换无限增长。调用方持 guard 锁。
func sweepLocked(now time.Time) {
	if now.Sub(guard.lastSweep) < guardSweepInterval {
		return
	}
	guard.lastSweep = now
	for key, gate := range guard.tokens {
		if gate.probe == nil && !now.Before(gate.rejectUntil) && now.Sub(gate.lastUsed) > guardIdleTTL {
			delete(guard.tokens, key)
		}
	}
	for key, gate := range guard.rateLimit {
		if now.Sub(gate.until) > guardIdleTTL {
			delete(guard.rateLimit, key)
		}
	}
	for key, at := range guard.nodeAuth {
		if now.Sub(at) >= AuthRejectCooldown {
			delete(guard.nodeAuth, key)
		}
	}
}

func rateLimitKey(serverURL, realmID string) string {
	return serverURL + "\x00" + realmID
}

func isAuthRejectStatus(code int) bool {
	return code == 401 || code == 403
}

// ConnectCooldown 返回 Connect 此刻会直接返回的冷却错误（token 被拒 / 503 退避），
// 不在冷却期返回 nil。调用方可在 STUN 之前先问一句，冷却期内省掉 STUN。
func (c *ControlClient) ConnectCooldown(realmID string) error {
	now := nowFunc()
	guard.Lock()
	defer guard.Unlock()
	if gate := guard.tokens[tokenKey(c.token)]; gate != nil && gate.rejectErr != nil && now.Before(gate.rejectUntil) {
		return gate.rejectErr
	}
	if gate := guard.rateLimit[rateLimitKey(c.serverURL, realmID)]; gate != nil && gate.err != nil && now.Before(gate.until) {
		return gate.err
	}
	return nil
}

// AuthCooldown 只看 token 鉴权冷却（401/403），不看 503 退避。给自己处理 503 的调用方
// （ConnectWithoutRateLimitGate）在 STUN 之前先问一句用。
func (c *ControlClient) AuthCooldown() error {
	now := nowFunc()
	guard.Lock()
	defer guard.Unlock()
	if gate := guard.tokens[tokenKey(c.token)]; gate != nil && gate.rejectErr != nil && now.Before(gate.rejectUntil) {
		return gate.rejectErr
	}
	return nil
}

// IsRateLimited 报告 err 是否是会合面 503（限流）。
func IsRateLimited(err error) bool {
	statusErr := findStatusError(err)
	return statusErr != nil && statusErr.StatusCode == 503
}

// guardedConnect 包住一次真正的 /connect 请求 do()。do 返回的 error 会原样作为
// Connect 的返回值；冷却期内返回的是**上次的同一个错误对象**，不包装、不改措辞。
//
// rateGate=false 时不看、也不记 503 退避（调用方自己排队、退避，见 kernel
// transport/realm/connect_pacer.go）；401/403 冷却和上报照旧。
func (c *ControlClient) guardedConnect(ctx context.Context, realmID string, rateGate bool, do func() (*ConnectResponse, error)) (*ConnectResponse, error) {
	key := tokenKey(c.token)
	rlKey := rateLimitKey(c.serverURL, realmID)
	// myProbe 是本次调用建的探路通道（非 nil = 本次是探路者）。完成时只关它自己，
	// 不按 gate.probe 去关：ResetConnectGuard 可能在途中换掉了 gate。
	var myProbe chan struct{}
	for {
		now := nowFunc()
		guard.Lock()
		sweepLocked(now)
		gate := guard.tokens[key]
		if gate == nil {
			gate = &tokenGate{}
			guard.tokens[key] = gate
		}
		gate.lastUsed = now
		if gate.rejectErr != nil && now.Before(gate.rejectUntil) {
			err := gate.rejectErr
			guard.Unlock()
			return nil, err
		}
		if rl := guard.rateLimit[rlKey]; rateGate && rl != nil && rl.err != nil && now.Before(rl.until) {
			err := rl.err
			guard.Unlock()
			return nil, err
		}
		if !gate.admitted {
			if gate.probe != nil {
				wait := gate.probe
				guard.Unlock()
				select {
				case <-wait:
					continue
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			myProbe = make(chan struct{})
			gate.probe = myProbe
		}
		guard.Unlock()
		break
	}

	response, err := do()

	var statusErr *StatusError
	if err != nil {
		statusErr = findStatusError(err)
	}
	countConnect(OutboundTagFromContext(ctx), realmID, statusErr != nil && statusErr.StatusCode == 503)
	var report bool
	now := nowFunc()
	guard.Lock()
	gate := guard.tokens[key]
	if gate == nil {
		// 只可能是被 sweep 掉了（sweep 不删有探路在途的条目）；补一条。
		gate = &tokenGate{lastUsed: now}
		guard.tokens[key] = gate
	}
	switch {
	case err == nil:
		gate.admitted = true
		if rateGate {
			delete(guard.rateLimit, rlKey)
		}
	case statusErr != nil && isAuthRejectStatus(statusErr.StatusCode):
		gate.admitted = false
		// 并发在途的请求可能同时收到 401/403：只有开启冷却的那一次上报。
		if gate.rejectErr == nil || !now.Before(gate.rejectUntil) {
			gate.rejectErr = err
			gate.rejectUntil = now.Add(AuthRejectCooldown)
			report = true
		}
	case statusErr != nil && statusErr.StatusCode == 503 && !rateGate:
		gate.admitted = true
	case statusErr != nil && statusErr.StatusCode == 503:
		gate.admitted = true
		rl := guard.rateLimit[rlKey]
		if rl == nil {
			rl = &rateLimitGate{}
			guard.rateLimit[rlKey] = rl
		}
		if rl.backoff == 0 {
			rl.backoff = rateLimitBackoffMin
		} else {
			rl.backoff = min(rl.backoff*2, rateLimitBackoffMax)
		}
		rl.err = err
		rl.until = now.Add(rl.backoff)
	default:
		// 网络错误、其他状态码：token 没被判定为无效，放行后续并发请求。
		gate.admitted = true
	}
	if myProbe != nil {
		if gate.probe == myProbe {
			gate.probe = nil
		}
		close(myProbe)
	}
	guard.Unlock()

	if report {
		c.reportRendezvousReject(ctx, realmID, statusErr)
	}
	return response, err
}

func findStatusError(err error) *StatusError {
	for err != nil {
		if statusErr, ok := err.(*StatusError); ok {
			return statusErr
		}
		unwrapper, ok := err.(interface{ Unwrap() error })
		if !ok {
			return nil
		}
		err = unwrapper.Unwrap()
	}
	return nil
}

func (c *ControlClient) reportRendezvousReject(ctx context.Context, realmID string, statusErr *StatusError) {
	handler := authRejectHandler.Load()
	if handler == nil && c.logger == nil {
		return
	}
	tag := OutboundTagFromContext(ctx)
	fp := TokenFingerprint(c.token)
	if c.logger != nil {
		c.logger.Warn(FormatAuthRejectLog(statusErr.StatusCode, statusErr.ErrorCode, realmID, tag, fp))
	}
	if handler != nil {
		(*handler)(AuthRejectEvent{
			Source:      AuthRejectSourceRendezvous,
			RealmID:     realmID,
			OutboundTag: tag,
			Status:      statusErr.StatusCode,
			Error:       statusErr.ErrorCode,
			Message:     statusErr.Message,
			TokenFP:     fp,
		})
	}
}

// FormatAuthRejectLog 按 AuthRejectLogFormat 格式化 K2 日志行。
// 空字段照写（"error: ,"），不省略字段名。
func FormatAuthRejectLog(status int, errorCode, realmID, outboundTag, tokenFP string) string {
	var b strings.Builder
	b.WriteString("realm: rendezvous auth rejected, status code: ")
	b.WriteString(strconv.Itoa(status))
	b.WriteString(", error: ")
	b.WriteString(errorCode)
	b.WriteString(", realm_id: ")
	b.WriteString(realmID)
	b.WriteString(", outbound_tag: ")
	b.WriteString(outboundTag)
	b.WriteString(", token_fp: ")
	b.WriteString(tokenFP)
	return b.String()
}

// ReportNodeAuthRejected 上报 hy2 节点认证失败（source=node_auth）。
// 同一张 token、同一个 outbound_tag 在 AuthRejectCooldown 内只报一次。
// 未注册上报出口时什么都不做（不记去重、不序列化）。
func ReportNodeAuthRejected(token, realmID, outboundTag string, status int, message string) {
	handler := authRejectHandler.Load()
	if handler == nil {
		return
	}
	key := nodeAuthKey{token: tokenKey(token), tag: outboundTag}
	now := nowFunc()
	guard.Lock()
	sweepLocked(now)
	if last, ok := guard.nodeAuth[key]; ok && now.Sub(last) < AuthRejectCooldown {
		guard.Unlock()
		return
	}
	guard.nodeAuth[key] = now
	guard.Unlock()
	(*handler)(AuthRejectEvent{
		Source:      AuthRejectSourceNodeAuth,
		RealmID:     realmID,
		OutboundTag: outboundTag,
		Status:      status,
		Message:     message,
		TokenFP:     TokenFingerprint(token),
	})
}

// ResetConnectGuard 清掉全部 token 冷却、503 退避和 node_auth 上报去重（答复 Q1）。
// 用户手动发起连接时由壳侧调用：定稿 4.3「手动点连接立即再走一遍」不能被 5 分钟冷却挡住。
// 清掉后同一张 token 再被拒会重新上报。并发安全，任何时刻调用都可以；
// 在途的探路请求照常完成，它的等待者会重新走一遍判断。
func ResetConnectGuard() {
	guard.Lock()
	defer guard.Unlock()
	guard.tokens = make(map[[sha256.Size]byte]*tokenGate)
	guard.rateLimit = make(map[string]*rateLimitGate)
	guard.nodeAuth = make(map[nodeAuthKey]time.Time)
}

// SetLogger 设置 K2 日志行的输出口；nil = 不打日志（回调照常）。
func (c *ControlClient) SetLogger(l logger.Logger) {
	c.logger = l
}

// ---- /connect 计数（Apple 需求单 K4 / service-quality #15）----
//
// 按出站 tag + realm_id 累计：真正发出的 /connect 次数、其中会合面回 503 的次数。
// 从进程启动起只增不减；ResetConnectGuard 不清它。冷却期内没发出去的请求不算。
// hy2 与五协议都经 guardedConnect，所以两边都计。

// ConnectStat 是一个出站的 /connect 计数。JSON 名就是对外契约，只增不改。
type ConnectStat struct {
	OutboundTag           string `json:"outbound_tag"`
	RealmID               string `json:"realm_id"`
	RendezvousRequests    int64  `json:"rendezvous_requests"`
	RendezvousRateLimited int64  `json:"rendezvous_rate_limited"`
}

type connectStatKey struct {
	tag     string
	realmID string
}

var connectStats = struct {
	sync.Mutex
	byKey map[connectStatKey]*ConnectStat
}{byKey: make(map[connectStatKey]*ConnectStat)}

func countConnect(tag, realmID string, rateLimited bool) {
	connectStats.Lock()
	defer connectStats.Unlock()
	key := connectStatKey{tag: tag, realmID: realmID}
	stat := connectStats.byKey[key]
	if stat == nil {
		stat = &ConnectStat{OutboundTag: tag, RealmID: realmID}
		connectStats.byKey[key] = stat
	}
	stat.RendezvousRequests++
	if rateLimited {
		stat.RendezvousRateLimited++
	}
}

// ConnectStats 返回各出站计数的快照，按 outbound_tag、realm_id 排序。
func ConnectStats() []ConnectStat {
	connectStats.Lock()
	out := make([]ConnectStat, 0, len(connectStats.byKey))
	for _, stat := range connectStats.byKey {
		out = append(out, *stat)
	}
	connectStats.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].OutboundTag != out[j].OutboundTag {
			return out[i].OutboundTag < out[j].OutboundTag
		}
		return out[i].RealmID < out[j].RealmID
	})
	return out
}
