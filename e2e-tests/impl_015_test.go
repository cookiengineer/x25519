package e2e_test

import (
	"github.com/cookiengineer/x25519/lab"
	"math/big"
	"testing"
)

// TestE2E_IMPL_015_GenericInvalidCurve demonstrates X25519-IMPL-015.
func TestE2E_IMPL_015_GenericInvalidCurve(t *testing.T) {
	secret := int64(42)
	recovered, leaks, err := lab.InvalidCurveAttack(big.NewInt(secret))
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Int64() != secret {
		t.Fatalf("recovered %s, want %d", recovered, secret)
	}
	t.Logf("generic invalid-curve fallback recovered scalar %d from %d leaks", recovered.Int64(), len(leaks))
}
