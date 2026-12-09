package realm

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	squic "github.com/sagernet/sing-quic/hysteria2/realm"
)

var errRateLimited = &squic.StatusError{StatusCode: 503, ErrorCode: "rate_limited"}

// fakeSleeps 把 sleepPacer 换成不真睡、只记下时长的版本。
func fakeSleeps(t *testing.T) *[]time.Duration {
	t.Helper()
	var (
		mu    sync.Mutex
		slept []time.Duration
	)
	sleepPacer = func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		slept = append(slept, d)
		mu.Unlock()
		return ctx.Err()
	}
	t.Cleanup(func() { sleepPacer = sleepContext })
	return &slept
}

func scriptedSender(results ...error) (connectSender, *atomic.Int32) {
	var calls atomic.Int32
	return func(ctx context.Context, realmID string, addresses []netip.AddrPort, metadata squic.PunchMetadata) (*squic.ConnectResponse, error) {
		i := int(calls.Add(1)) - 1
		if i < len(results) && results[i] != nil {
			return nil, results[i]
		}
		return &squic.ConnectResponse{}, nil
	}, &calls
}

// K2:同一会合面 + realm 同时最多 4 个 /connect 在途,其余排队,最后全部完成。
func TestPacedConnectCapsInFlight(t *testing.T) {
	var inFlight, peak atomic.Int32
	release := make(chan struct{})
	send := func(ctx context.Context, realmID string, addresses []netip.AddrPort, metadata squic.PunchMetadata) (*squic.ConnectResponse, error) {
		now := inFlight.Add(1)
		for {
			old := peak.Load()
			if now <= old || peak.CompareAndSwap(old, now) {
				break
			}
		}
		<-release
		inFlight.Add(-1)
		return &squic.ConnectResponse{}, nil
	}
	const dials = 12
	var wg sync.WaitGroup
	errs := make(chan error, dials)
	for i := 0; i < dials; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := pacedConnect(context.Background(), send, "https://cap.test", "egress-cap", nil, squic.PunchMetadata{}, nil)
			errs <- err
		}()
	}
	time.Sleep(100 * time.Millisecond)
	if got := inFlight.Load(); got != connectMaxInFlight {
		t.Fatalf("在途应为 %d,实际 %d", connectMaxInFlight, got)
	}
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("排队的拨号不应失败:%v", err)
		}
	}
	if peak.Load() > connectMaxInFlight {
		t.Fatalf("峰值在途 %d 超过上限", peak.Load())
	}
}

// 不同 realm 各排各的队。
func TestPacedConnectLanesAreIndependent(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	blocking := func(ctx context.Context, realmID string, addresses []netip.AddrPort, metadata squic.PunchMetadata) (*squic.ConnectResponse, error) {
		<-block
		return &squic.ConnectResponse{}, nil
	}
	for i := 0; i < connectMaxInFlight; i++ {
		go pacedConnect(context.Background(), blocking, "https://lane.test", "egress-full", nil, squic.PunchMetadata{}, nil)
	}
	time.Sleep(50 * time.Millisecond)
	send, _ := scriptedSender()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := pacedConnect(ctx, send, "https://lane.test", "egress-other", nil, squic.PunchMetadata{}, nil); err != nil {
		t.Fatalf("另一个 realm 不应被挡:%v", err)
	}
}

// 排队中拨号取消即退出。
func TestPacedConnectQueueHonorsCancel(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	blocking := func(ctx context.Context, realmID string, addresses []netip.AddrPort, metadata squic.PunchMetadata) (*squic.ConnectResponse, error) {
		<-block
		return &squic.ConnectResponse{}, nil
	}
	for i := 0; i < connectMaxInFlight; i++ {
		go pacedConnect(context.Background(), blocking, "https://cancel.test", "egress-c", nil, squic.PunchMetadata{}, nil)
	}
	time.Sleep(50 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	send, calls := scriptedSender()
	if _, err := pacedConnect(ctx, send, "https://cancel.test", "egress-c", nil, squic.PunchMetadata{}, nil); err == nil {
		t.Fatal("名额满且超时,应失败")
	}
	if calls.Load() != 0 {
		t.Fatal("没拿到名额不应发出")
	}
}

// K3:503 后按 0.5 / 1 / 2 秒重试,成功即返回;trace 记下发出次数和 503 次数。
func TestPacedConnectRetriesRateLimited(t *testing.T) {
	slept := fakeSleeps(t)
	send, calls := scriptedSender(errRateLimited, errRateLimited, nil)
	trace := NewTrace("egress-retry", "shadowsocks")
	if _, err := pacedConnect(context.Background(), send, "https://retry.test", "egress-retry", nil, squic.PunchMetadata{}, trace); err != nil {
		t.Fatalf("第三次应成功:%v", err)
	}
	if calls.Load() != 3 {
		t.Fatalf("应发 3 次,实际 %d", calls.Load())
	}
	if len(*slept) != 2 || (*slept)[0] > 500*time.Millisecond || (*slept)[0] < 400*time.Millisecond ||
		(*slept)[1] > time.Second || (*slept)[1] < 900*time.Millisecond {
		t.Fatalf("等待时长不对:%v", *slept)
	}
	if trace.RendezvousRequests != 3 || trace.RendezvousRateLimited != 2 {
		t.Fatalf("trace 计数不对:%d / %d", trace.RendezvousRequests, trace.RendezvousRateLimited)
	}
	summary := trace.summarize()
	if summary.RendezvousRequests != 3 || summary.RendezvousRateLimited != 2 {
		t.Fatalf("摘要计数不对:%+v", summary)
	}
}

// K3:重试用完仍是 503 就返回 503 原错误(归 rendezvous_rate_limited)。
func TestPacedConnectGivesUpAfterRetries(t *testing.T) {
	fakeSleeps(t)
	send, calls := scriptedSender(errRateLimited, errRateLimited, errRateLimited, errRateLimited, errRateLimited)
	_, err := pacedConnect(context.Background(), send, "https://giveup.test", "egress-g", nil, squic.PunchMetadata{}, nil)
	if !squic.IsRateLimited(err) {
		t.Fatalf("应返回 503,得到 %v", err)
	}
	if got := calls.Load(); int(got) != 1+len(connectRetryDelays) {
		t.Fatalf("应发 %d 次,实际 %d", 1+len(connectRetryDelays), got)
	}
	if code := classifyError(err); code != ErrCodeRendezvousRateLimited {
		t.Fatalf("错误码应为 %s,得到 %s", ErrCodeRendezvousRateLimited, code)
	}
}

// 剩余超时不够等下一次:立即返回 503,不空等到超时。
func TestPacedConnectNoRetryPastDeadline(t *testing.T) {
	slept := fakeSleeps(t)
	send, calls := scriptedSender(errRateLimited, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err := pacedConnect(ctx, send, "https://deadline.test", "egress-d", nil, squic.PunchMetadata{}, nil)
	if !squic.IsRateLimited(err) {
		t.Fatalf("应返回 503,得到 %v", err)
	}
	if calls.Load() != 1 || len(*slept) != 0 {
		t.Fatalf("不应重试:发 %d 次,等 %v", calls.Load(), *slept)
	}
}

// 非 503 错误不重试。
func TestPacedConnectDoesNotRetryOtherErrors(t *testing.T) {
	fakeSleeps(t)
	send, calls := scriptedSender(&squic.StatusError{StatusCode: 401, ErrorCode: "unauthorized"})
	_, err := pacedConnect(context.Background(), send, "https://other.test", "egress-o", nil, squic.PunchMetadata{}, nil)
	if err == nil || calls.Load() != 1 {
		t.Fatalf("401 应直接返回:err=%v calls=%d", err, calls.Load())
	}
}

// 503 后同队的其他拨号也先等到暂停结束再发。
func TestPacedConnectPauseAppliesToLane(t *testing.T) {
	slept := fakeSleeps(t)
	lane := laneFor("https://pause.test", "egress-p")
	lane.extendPause(time.Now().Add(time.Second))
	send, _ := scriptedSender()
	if _, err := pacedConnect(context.Background(), send, "https://pause.test", "egress-p", nil, squic.PunchMetadata{}, nil); err != nil {
		t.Fatal(err)
	}
	if len(*slept) != 1 || (*slept)[0] < 900*time.Millisecond {
		t.Fatalf("应先等暂停结束:%v", *slept)
	}
}
