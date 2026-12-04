package ximpl_test

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"os"
	"strconv"
	"testing"

	"github.com/cookiengineer/x25519/testutil"
	"github.com/cookiengineer/x25519/timing"
)

// TestP256ECDHTiming demonstrates P256-SIDE-001.
//
// It measures crypto/ecdh.P256 across two disjoint pools of private keys.
// Using two pools keeps cache behavior comparable between the classes; a fixed
// key versus a pool would mostly measure cache reuse. A
// significant result is a key-dependent timing signal worth investigating,
// while a non-significant result does not prove constant-time behavior.
func TestP256ECDHTiming(t *testing.T) {
	if testing.Short() {
		t.Skip("P-256 ECDH timing diagnostic skipped in -short mode")
	}
	if os.Getenv("P256_TIMING") == "" {
		t.Skip("set P256_TIMING=1 to run the P-256 ECDH timing diagnostic")
	}

	keySeed := timingEnvUint64("P256_TIMING_KEY_SEED", 6101)
	curve := ecdh.P256()
	peer, err := curve.GenerateKey(testutil.Reader(keySeed))
	if err != nil {
		t.Fatal(err)
	}
	peerPub := peer.PublicKey()

	const poolSize = 64
	poolA := make([]*ecdh.PrivateKey, poolSize)
	poolB := make([]*ecdh.PrivateKey, poolSize)
	inputsA := make([][]byte, poolSize)
	inputsB := make([][]byte, poolSize)
	for i := 0; i < poolSize; i++ {
		poolA[i], err = curve.GenerateKey(testutil.Reader(keySeed + 1000 + uint64(i)))
		if err != nil {
			t.Fatal(err)
		}
		poolB[i], err = curve.GenerateKey(testutil.Reader(keySeed + 2000 + uint64(i)))
		if err != nil {
			t.Fatal(err)
		}
		inputsA[i] = []byte{byte(i)}
		inputsB[i] = []byte{byte(i + poolSize)}
	}

	fn := func(input []byte) {
		var priv *ecdh.PrivateKey
		if int(input[0]) < poolSize {
			priv = poolA[int(input[0])]
		} else {
			priv = poolB[int(input[0])-poolSize]
		}
		if _, err := priv.ECDH(peerPub); err != nil {
			panic(err)
		}
	}

	res, err := timing.Measure(fn,
		inputsA,
		inputsB,
		timing.Config{
			Samples:   timingEnvInt("P256_TIMING_SAMPLES", 3000),
			BatchSize: 1,
			Warmup:    100,
			Seed:      timingEnvUint64("P256_TIMING_SEED", 6103),
			Threshold: 10,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("crypto/ecdh.P256 pools: A=%v (sd=%.0fns) B=%v (sd=%.0fns) t=%.3f df=%.1f p=%g d=%.3f CI95=%v..%v samples=%d",
		res.MeanA, res.StdA, res.MeanB, res.StdB, res.WelchT, res.WelchDF, res.PValue, res.CohensD,
		res.DiffCI95[0], res.DiffCI95[1], res.N)

	if os.Getenv("P256_TIMING_STRICT") != "" && res.LeakDetected {
		t.Fatalf("strict P-256 timing mode: significant ECDH difference detected (t=%.3f, p=%g)", res.WelchT, res.PValue)
	}
}

// TestP256ECDHWeightTiming demonstrates P256-SIDE-002.
//
// It compares low-Hamming-weight and high-Hamming-weight P-256 private scalars.
// It targets the classic double-and-add leakage model. A significant difference
// is a leakage signal; a non-significant result does not prove constant-time
// behavior.
func TestP256ECDHWeightTiming(t *testing.T) {
	if testing.Short() {
		t.Skip("P-256 ECDH weight timing diagnostic skipped in -short mode")
	}
	if os.Getenv("P256_TIMING") == "" {
		t.Skip("set P256_TIMING=1 to run the P-256 ECDH weight timing diagnostic")
	}

	keySeed := timingEnvUint64("P256_TIMING_KEY_SEED", 6501)
	curve := ecdh.P256()
	peer, err := curve.GenerateKey(testutil.Reader(keySeed))
	if err != nil {
		t.Fatal(err)
	}
	peerPub := peer.PublicKey()

	const poolSize = 32
	low := make([]*ecdh.PrivateKey, poolSize)
	high := make([]*ecdh.PrivateKey, poolSize)
	inputsA := make([][]byte, poolSize)
	inputsB := make([][]byte, poolSize)
	for i := 0; i < poolSize; i++ {
		lowScalar := make([]byte, 32)
		lowScalar[0] = 1
		lowScalar[31] = byte(i + 1)
		low[i], err = curve.NewPrivateKey(lowScalar)
		if err != nil {
			t.Fatal(err)
		}

		highScalar := testutil.Bytes(keySeed+1000+uint64(i), 32)
		highScalar[0] &= 0x7f
		highScalar[31] |= 1
		high[i], err = curve.NewPrivateKey(highScalar)
		if err != nil {
			t.Fatal(err)
		}

		inputsA[i] = []byte{byte(i)}
		inputsB[i] = []byte{byte(i + poolSize)}
	}

	fn := func(input []byte) {
		var priv *ecdh.PrivateKey
		if int(input[0]) < poolSize {
			priv = low[int(input[0])]
		} else {
			priv = high[int(input[0])-poolSize]
		}
		if _, err := priv.ECDH(peerPub); err != nil {
			panic(err)
		}
	}

	res, err := timing.Measure(fn,
		inputsA,
		inputsB,
		timing.Config{
			Samples:   timingEnvInt("P256_TIMING_SAMPLES", 3000),
			BatchSize: 1,
			Warmup:    100,
			Seed:      timingEnvUint64("P256_TIMING_SEED", 6503),
			Threshold: 10,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("crypto/ecdh.P256 low/high weight: A=%v (sd=%.0fns) B=%v (sd=%.0fns) t=%.3f df=%.1f p=%g d=%.3f CI95=%v..%v samples=%d",
		res.MeanA, res.StdA, res.MeanB, res.StdB, res.WelchT, res.WelchDF, res.PValue, res.CohensD,
		res.DiffCI95[0], res.DiffCI95[1], res.N)

	if os.Getenv("P256_TIMING_STRICT") != "" && res.LeakDetected {
		t.Fatalf("strict P-256 timing mode: significant ECDH weight difference detected (t=%.3f, p=%g)", res.WelchT, res.PValue)
	}
}

// TestP256ECDSATiming demonstrates P256-SIDE-003.
//
// It measures deterministic crypto/ecdsa signing across two disjoint pools of
// private keys. Passing a nil random source selects RFC 6979 deterministic
// nonces, which removes RNG noise. Two pools keep cache behavior comparable
// between the classes; a fixed key versus a pool would mostly measure cache
// reuse.
func TestP256ECDSATiming(t *testing.T) {
	if testing.Short() {
		t.Skip("P-256 ECDSA timing diagnostic skipped in -short mode")
	}
	if os.Getenv("P256_TIMING") == "" {
		t.Skip("set P256_TIMING=1 to run the P-256 ECDSA timing diagnostic")
	}

	keySeed := timingEnvUint64("P256_TIMING_KEY_SEED", 6301)
	const poolSize = 64
	poolA := make([]*ecdsa.PrivateKey, poolSize)
	poolB := make([]*ecdsa.PrivateKey, poolSize)
	inputsA := make([][]byte, poolSize)
	inputsB := make([][]byte, poolSize)
	for i := 0; i < poolSize; i++ {
		var err error
		poolA[i], err = ecdsa.GenerateKey(elliptic.P256(), testutil.Reader(keySeed+1000+uint64(i)))
		if err != nil {
			t.Fatal(err)
		}
		poolB[i], err = ecdsa.GenerateKey(elliptic.P256(), testutil.Reader(keySeed+2000+uint64(i)))
		if err != nil {
			t.Fatal(err)
		}
		inputsA[i] = []byte{byte(i)}
		inputsB[i] = []byte{byte(i + poolSize)}
	}

	hash := sha256.Sum256([]byte("P-256 ECDSA timing diagnostic"))
	fn := func(input []byte) {
		var key *ecdsa.PrivateKey
		if int(input[0]) < poolSize {
			key = poolA[int(input[0])]
		} else {
			key = poolB[int(input[0])-poolSize]
		}
		if _, err := key.Sign(nil, hash[:], crypto.SHA256); err != nil {
			panic(err)
		}
	}

	res, err := timing.Measure(fn,
		inputsA,
		inputsB,
		timing.Config{
			Samples:   timingEnvInt("P256_TIMING_SAMPLES", 3000),
			BatchSize: 1,
			Warmup:    100,
			Seed:      timingEnvUint64("P256_TIMING_SEED", 6303),
			Threshold: 10,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("crypto/ecdsa.P256 deterministic sign pools: A=%v (sd=%.0fns) B=%v (sd=%.0fns) t=%.3f df=%.1f p=%g d=%.3f CI95=%v..%v samples=%d",
		res.MeanA, res.StdA, res.MeanB, res.StdB, res.WelchT, res.WelchDF, res.PValue, res.CohensD,
		res.DiffCI95[0], res.DiffCI95[1], res.N)

	if os.Getenv("P256_TIMING_STRICT") != "" && res.LeakDetected {
		t.Fatalf("strict P-256 timing mode: significant ECDSA difference detected (t=%.3f, p=%g)", res.WelchT, res.PValue)
	}
}

func timingEnvUint64(name string, fallback uint64) uint64 {
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return fallback
	}
	return parsed
}

func timingEnvInt(name string, fallback int) int {
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}
