package e2e_test

import (
	"crypto/ecdh"
	"os"
	"testing"

	"github.com/cookiengineer/x25519/testutil"
	"github.com/cookiengineer/x25519/timing"
)

// TestE2E_TIMING_006_CryptoECDHDudect demonstrates X25519-SIDE-006.
//
// This is a diagnostic dudect-style measurement of Go's crypto/ecdh X25519
// implementation. It is skipped unless X25519_TIMING=1 is set. It reports a
// result but does not fail by default: a significant t-value would be a
// finding, while a non-significant one does not prove constant-time behavior.
func TestE2E_TIMING_006_CryptoECDHDudect(t *testing.T) {
	if testing.Short() {
		t.Skip("crypto/ecdh timing diagnostic skipped in -short mode")
	}
	if os.Getenv("X25519_TIMING") == "" {
		t.Skip("set X25519_TIMING=1 to run the crypto/ecdh timing diagnostic")
	}

	curve := ecdh.X25519()
	base := make([]byte, 32)
	base[0] = 9
	pub, err := curve.NewPublicKey(base)
	if err != nil {
		t.Fatal(err)
	}

	privA, err := curve.GenerateKey(testutil.Reader(3001))
	if err != nil {
		t.Fatal(err)
	}
	const poolSize = 64
	privsB := make([]*ecdh.PrivateKey, poolSize)
	inputsB := make([][]byte, poolSize)
	for i := range privsB {
		privsB[i], err = curve.GenerateKey(testutil.Reader(uint64(4000 + i)))
		if err != nil {
			t.Fatal(err)
		}
		inputsB[i] = []byte{byte(i + 1)}
	}

	fn := func(input []byte) {
		priv := privA
		if input[0] != 0 {
			priv = privsB[int(input[0])-1]
		}
		if _, err := priv.ECDH(pub); err != nil {
			panic(err)
		}
	}

	res, err := timing.Measure(fn,
		[][]byte{{0}},
		inputsB,
		timing.Config{
			Samples:   3000,
			BatchSize: 1,
			Warmup:    100,
			Seed:      5001,
			Threshold: 10,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("crypto/ecdh X25519: A=%v (sd=%.0fns) B=%v (sd=%.0fns) t=%.3f df=%.1f p=%g d=%.3f CI95=%v..%v samples=%d",
		res.MeanA, res.StdA, res.MeanB, res.StdB, res.WelchT, res.WelchDF, res.PValue, res.CohensD,
		res.DiffCI95[0], res.DiffCI95[1], res.N)

	if os.Getenv("X25519_TIMING_STRICT") != "" && res.LeakDetected {
		t.Fatalf("strict timing mode: significant difference detected (t=%.3f, p=%g)", res.WelchT, res.PValue)
	}
}
