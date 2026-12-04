package xlab_test

import (
	"math/big"
	"testing"

	"github.com/cookiengineer/x25519/lab"
)

// TestX25519_IMPL_010_InvalidCurve demonstrates X25519-IMPL-010.
func TestX25519_IMPL_010_InvalidCurve(t *testing.T) {
	for _, secret := range []int64{0, 1, 42, 96} {
		got, leaks, err := lab.InvalidCurveAttack(big.NewInt(secret))
		if err != nil {
			t.Fatalf("secret %d: %v", secret, err)
		}
		if got.Int64() != secret {
			t.Fatalf("recovered %s, want %d (leaks: %+v)", got, secret, leaks)
		}
		if len(leaks) < 4 {
			t.Fatalf("expected multiple leaks, got %+v", leaks)
		}
	}
}

func TestToyInvalidCurveOrders(t *testing.T) {
	for _, tc := range []struct {
		b     int64
		order int
	}{
		{7, 3},
		{11, 5},
		{11, 7},
		{2, 13},
		{2, 2},
	} {
		c := lab.NewWCurve(97, 1, tc.b)
		p, err := c.FindPointOfOrder(tc.order)
		if err != nil {
			t.Fatal(err)
		}
		if !c.OnCurve(p) {
			t.Fatalf("point of order %d is not on curve b=%d", tc.order, tc.b)
		}
	}
}
