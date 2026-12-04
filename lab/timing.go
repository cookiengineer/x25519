package lab

import (
	"crypto/ecdh"
	"crypto/rand"
	"math/big"

	"github.com/cookiengineer/x25519/timing"
)

// LadderBranchTrace returns a deterministic trace of the conditional swaps in
// a Montgomery ladder. With constantTime=false the trace depends on the
// scalar bits; with constantTime=true every iteration records the same
// operation.
//
// This is a model for side-channel reasoning, not a measurement of a real CPU.
func LadderBranchTrace(scalar *big.Int, bits int, constantTime bool) []string {
	if scalar == nil {
		return nil
	}
	if bits <= 0 {
		bits = scalar.BitLen()
	}
	trace := make([]string, 0, bits)
	swap := 0
	for t := bits - 1; t >= 0; t-- {
		kt := int(scalar.Bit(t))
		swap ^= kt
		if constantTime {
			// The mask depends on swap, but the executed operation does not.
			_ = -swap
			trace = append(trace, "cswap")
		} else {
			if swap != 0 {
				trace = append(trace, "swap")
			} else {
				trace = append(trace, "keep")
			}
		}
		swap = kt
	}
	return trace
}

// MeasureX25519 compares a fixed X25519 private key against a pool of random
// private keys using the timing package. It is a convenience wrapper for
// diagnostics, not a proof of constant-time behavior.
func MeasureX25519(samples int) (timing.Result, error) {
	if samples <= 0 {
		samples = 1000
	}
	curve := ecdh.X25519()
	base := make([]byte, 32)
	base[0] = 9
	pub, err := curve.NewPublicKey(base)
	if err != nil {
		return timing.Result{}, err
	}
	fixed, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return timing.Result{}, err
	}
	const poolSize = 64
	pool := make([]*ecdh.PrivateKey, poolSize)
	inputsB := make([][]byte, poolSize)
	for i := range pool {
		pool[i], err = curve.GenerateKey(rand.Reader)
		if err != nil {
			return timing.Result{}, err
		}
		inputsB[i] = []byte{byte(i + 1)}
	}
	fn := func(input []byte) {
		priv := fixed
		if input[0] != 0 {
			priv = pool[int(input[0])-1]
		}
		if _, err := priv.ECDH(pub); err != nil {
			panic(err)
		}
	}
	return timing.Measure(fn, [][]byte{{0}}, inputsB, timing.Config{
		Samples:   samples,
		BatchSize: 1,
		Warmup:    50,
		Seed:      1,
		Threshold: 10,
	})
}
