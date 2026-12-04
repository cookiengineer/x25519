package timing

import (
	"math"
	"math/rand/v2"
	"time"
)

// Noise describes additive and quantization noise for simulated experiments.
type Noise struct {
	// GaussianSigma is the standard deviation of additive Gaussian noise.
	GaussianSigma time.Duration
	// UniformJitter is the maximum absolute value of additive uniform noise.
	UniformJitter time.Duration
	// Quantization rounds the result to this granularity.
	Quantization time.Duration
}

// Simulate adds noise to a set of durations. It is deterministic for a given
// seed.
func Simulate(samples []time.Duration, noise Noise, seed uint64) []time.Duration {
	rng := rand.New(rand.NewPCG(seed, seed^0xa0761d6478bd642f))
	out := make([]time.Duration, len(samples))
	for i, d := range samples {
		ns := float64(d.Nanoseconds())
		if noise.GaussianSigma != 0 {
			sigma := math.Abs(float64(noise.GaussianSigma.Nanoseconds()))
			ns += rng.NormFloat64() * sigma
		}
		if noise.UniformJitter != 0 {
			jitter := math.Abs(float64(noise.UniformJitter.Nanoseconds()))
			ns += (rng.Float64()*2 - 1) * jitter
		}
		if ns < 0 {
			ns = 0
		}
		if noise.Quantization > 0 {
			q := float64(noise.Quantization.Nanoseconds())
			ns = math.Round(ns/q) * q
		}
		out[i] = time.Duration(ns)
	}
	return out
}
