package tuic

import (
	"testing"
	"time"
)

func TestRTTTrackerReport(t *testing.T) {
	tracker := &rttTracker{readyAt: time.Now().Add(-time.Minute)}
	if r := tracker.report("closed"); r.RTTSamples != 0 || r.RTTP50 != 0 || r.CloseReason != "closed" {
		t.Fatalf("empty tracker: %+v", r)
	}
	for _, ms := range []int{30, 10, 20, 40, 100} {
		tracker.rtts = append(tracker.rtts, time.Duration(ms)*time.Millisecond)
	}
	r := tracker.report("idle_timeout")
	if r.RTTSamples != 5 || r.RTTP50 != 30*time.Millisecond || r.RTTP95 != 100*time.Millisecond {
		t.Fatalf("got %+v", r)
	}
	if r.Duration < time.Minute {
		t.Fatalf("duration %v", r.Duration)
	}
}
