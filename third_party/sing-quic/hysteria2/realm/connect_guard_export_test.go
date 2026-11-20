package realm

import "time"

// resetGuardForTest 清空包级状态（仅单测用）。
func resetGuardForTest() {
	ResetConnectGuard()
	guard.Lock()
	guard.lastSweep = time.Time{}
	guard.Unlock()
}
