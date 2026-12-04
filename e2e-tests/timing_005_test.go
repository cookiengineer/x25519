package e2e_test

import (
	"github.com/cookiengineer/x25519/lab"
	"testing"
)

// TestE2E_SIDE_005_ConstantTimeControl demonstrates X25519-SIDE-005.
func TestE2E_SIDE_005_ConstantTimeControl(t *testing.T) {
	secret := uint8(0xA5)
	leaky := lab.StepTraceBitMedians(lab.LeakyLadderStepTrace(secret, 0, 30))
	constant := lab.StepTraceBitMedians(lab.ConstantTimeStepTrace(secret, 0, 30))

	leakySpread := durationSpread(leaky)
	constantSpread := durationSpread(constant)
	if leakySpread < durationMean(leaky)/2 {
		t.Fatalf("leaky trace did not show a clear spread: spread=%v mean=%v", leakySpread, durationMean(leaky))
	}
	if constantSpread > durationMean(constant)/2 {
		t.Fatalf("constant-time trace showed a large spread: spread=%v mean=%v", constantSpread, durationMean(constant))
	}
	t.Logf("leaky spread=%v constant-time spread=%v", leakySpread, constantSpread)
}
