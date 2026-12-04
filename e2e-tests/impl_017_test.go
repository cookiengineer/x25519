package e2e_test

import (
	"crypto/ecdh"
	"github.com/cookiengineer/x25519/curve"
	"github.com/cookiengineer/x25519/testutil"
	"testing"
)

// TestE2E_IMPL_017_ErrorOracleFingerprinting demonstrates X25519-IMPL-017.
func TestE2E_IMPL_017_ErrorOracleFingerprinting(t *testing.T) {
	c := ecdh.X25519()
	priv, err := c.GenerateKey(testutil.Reader(8201))
	if err != nil {
		t.Fatal(err)
	}

	low := curve.KnownLowOrderU()[0]
	lowPub, err := c.NewPublicKey(low)
	if err != nil {
		t.Fatal(err)
	}
	_, lowErr := priv.ECDH(lowPub)
	if lowErr == nil {
		t.Fatal("expected low-order rejection")
	}

	var twist []byte
	for seed := uint64(1); seed < 1000; seed++ {
		candidate := testutil.Bytes(seed, 32)
		onCurve, onTwist := curve.UIsOnCurve(candidate)
		if !onCurve && onTwist {
			twist = candidate
			break
		}
	}
	if twist == nil {
		t.Fatal("no twist point found")
	}
	twistPub, err := c.NewPublicKey(twist)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := priv.ECDH(twistPub); err != nil {
		t.Fatalf("twist point was rejected: %v", err)
	}

	base := make([]byte, 32)
	base[0] = curve.BaseU
	variants := curve.NonCanonicalVariants(base)
	nonCanonicalOK := 0
	for _, variant := range variants[1:] {
		pub, err := c.NewPublicKey(variant)
		if err != nil {
			continue
		}
		if _, err := priv.ECDH(pub); err == nil {
			nonCanonicalOK++
		}
	}
	if nonCanonicalOK == 0 {
		t.Fatal("no non-canonical encoding was accepted")
	}
	t.Logf("fingerprint: low-order rejected=%v twist accepted=true non-canonical accepted=%d", lowErr != nil, nonCanonicalOK)
}
