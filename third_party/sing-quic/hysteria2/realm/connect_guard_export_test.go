package realm

import (
	"crypto/sha256"
	"time"
)

// resetGuardForTest 清空包级状态（仅单测用）。
func resetGuardForTest() {
	guard.Lock()
	defer guard.Unlock()
	guard.tokens = make(map[[sha256.Size]byte]*tokenGate)
	guard.rateLimit = make(map[string]*rateLimitGate)
	guard.nodeAuth = make(map[nodeAuthKey]time.Time)
	guard.lastSweep = time.Time{}
}
