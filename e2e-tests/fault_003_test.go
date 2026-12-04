package e2e_test

import (
	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/lab"
	"testing"
)

// TestE2E_FAULT_003_ClampBypass demonstrates X25519-FAULT-003.
func TestE2E_FAULT_003_ClampBypass(t *testing.T) {
	scalar := make([]byte, 32)
	scalar[0] = 0x05
	points, err := curve.LowOrderPoints()
	if err != nil {
		t.Fatal(err)
	}
	var low []byte
	for _, p := range points {
		if !p.Twist && p.Order == 8 {
			low = p.U
			break
		}
	}
	if low == nil {
		t.Fatal("no order-8 point")
	}
	safe := lab.FaultyClampedX25519(scalar, low, false)
	faulty := lab.FaultyClampedX25519(scalar, low, true)
	if !curve.IsZero(safe) {
		t.Fatalf("clamped output is non-zero: %x", safe)
	}
	if curve.IsZero(faulty) {
		t.Fatal("faulted clamp did not expose the small-subgroup residue")
	}
	candidates, err := lab.SmallSubgroupCandidates(scalar, low, 8)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range candidates {
		if c == 5%8 {
			found = true
		}
	}
	if !found {
		t.Fatalf("candidates %v do not contain the expected residue", candidates)
	}
	t.Logf("faulted clamp exposed order-8 candidates %v", candidates)
}
