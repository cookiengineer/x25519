// Package timing provides a small, dependency-free timing measurement harness
// for side-channel experiments.
//
// It is intended for audit and teaching work. It can measure two input classes,
// apply basic outlier trimming, and report Welch's t-test, a two-sided p-value,
// Cohen's d, a Mann-Whitney U test and a bootstrap confidence interval.
//
// A significant result is evidence of a timing difference, not proof of a
// practical remote attack. A non-significant result does not prove constant-time
// behavior. Use dedicated tools and code review for production assurance.
package timing

import (
	"errors"
	"math/rand/v2"
	"runtime"
	"runtime/debug"
	"sync"
	"time"
)

var measureMu sync.Mutex

// Config controls a measurement run.
type Config struct {
	// Samples is the total number of measured samples, split approximately
	// evenly between the two classes.
	Samples int
	// BatchSize is the number of calls bundled into one timed sample.
	BatchSize int
	// Warmup is the number of untimed calls per class before measuring.
	Warmup int
	// Seed makes the measurement schedule deterministic.
	Seed uint64
	// TrimFraction removes this fraction from each tail before computing
	// statistics. Zero or an invalid value uses 0.05.
	TrimFraction float64
	// Threshold is the absolute Welch t-value at which LeakDetected is set.
	// Zero uses 10.
	Threshold float64
	// BootstrapIterations controls the confidence interval calculation.
	// Zero uses 2000.
	BootstrapIterations int
}

func (c Config) withDefaults() Config {
	if c.Samples <= 0 {
		c.Samples = 1000
	}
	if c.BatchSize <= 0 {
		c.BatchSize = 1
	}
	if c.Warmup < 0 {
		c.Warmup = 0
	}
	if c.TrimFraction <= 0 || c.TrimFraction >= 0.5 {
		c.TrimFraction = 0.05
	}
	if c.Threshold <= 0 {
		c.Threshold = 10
	}
	if c.BootstrapIterations <= 0 {
		c.BootstrapIterations = 2000
	}
	return c
}

// Sample is one timing observation.
type Sample struct {
	Class    int
	Duration time.Duration
	Input    []byte
}

// Result summarizes a two-class timing comparison.
type Result struct {
	N            int
	SamplesA     int
	SamplesB     int
	MeanA        time.Duration
	MeanB        time.Duration
	RawMeanA     time.Duration
	RawMeanB     time.Duration
	MedianA      time.Duration
	MedianB      time.Duration
	StdA         float64 // nanoseconds
	StdB         float64 // nanoseconds
	WelchT       float64
	WelchDF      float64
	PValue       float64
	CohensD      float64
	ManU         float64
	ManP         float64
	DiffCI95     [2]time.Duration
	LeakDetected bool
	Threshold    float64
}

// Measure times fn for two classes of inputs.
func Measure(fn func([]byte), inputsA, inputsB [][]byte, cfg Config) (Result, error) {
	if fn == nil {
		return Result{}, errors.New("timing: nil function")
	}
	oracle := func(input []byte) time.Duration {
		start := time.Now()
		fn(input)
		return time.Since(start)
	}
	return MeasureOracle(oracle, inputsA, inputsB, cfg)
}

// MeasureOracle times an oracle that itself returns a duration. This is useful
// for simulated experiments and instrumented measurements.
func MeasureOracle(oracle func([]byte) time.Duration, inputsA, inputsB [][]byte, cfg Config) (Result, error) {
	if oracle == nil {
		return Result{}, errors.New("timing: nil oracle")
	}
	if len(inputsA) == 0 || len(inputsB) == 0 {
		return Result{}, errors.New("timing: both input classes must be non-empty")
	}
	cfg = cfg.withDefaults()

	// Measurements adjust process-wide runtime settings, so serialize them.
	measureMu.Lock()
	defer measureMu.Unlock()

	// Reduce scheduling and GC noise for the duration of the measurement.
	runtime.GC()
	oldProcs := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(oldProcs)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	oldGC := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(oldGC)

	for i := 0; i < cfg.Warmup; i++ {
		oracle(inputsA[i%len(inputsA)])
		oracle(inputsB[i%len(inputsB)])
	}

	rng := rand.New(rand.NewPCG(cfg.Seed, cfg.Seed^0x9e3779b97f4a7c15))
	samples := make([]Sample, 0, cfg.Samples)
	pairs := cfg.Samples / 2
	for i := 0; i < pairs; i++ {
		order := [2]int{0, 1}
		if rng.IntN(2) == 0 {
			order = [2]int{1, 0}
		}
		for _, class := range order {
			inputs := inputsA
			if class == 1 {
				inputs = inputsB
			}
			input := inputs[rng.IntN(len(inputs))]
			var total time.Duration
			for b := 0; b < cfg.BatchSize; b++ {
				total += oracle(input)
			}
			samples = append(samples, Sample{
				Class:    class,
				Duration: total / time.Duration(cfg.BatchSize),
				Input:    input,
			})
		}
	}
	return Compute(samples, cfg)
}

// Compute summarizes an existing set of samples.
func Compute(samples []Sample, cfg Config) (Result, error) {
	if len(samples) < 4 {
		return Result{}, errors.New("timing: need at least four samples")
	}
	cfg = cfg.withDefaults()

	var rawA, rawB []float64
	for _, s := range samples {
		switch s.Class {
		case 0:
			rawA = append(rawA, float64(s.Duration.Nanoseconds()))
		case 1:
			rawB = append(rawB, float64(s.Duration.Nanoseconds()))
		default:
			return Result{}, errors.New("timing: sample class must be 0 or 1")
		}
	}
	if len(rawA) < 2 || len(rawB) < 2 {
		return Result{}, errors.New("timing: need at least two samples per class")
	}

	a := trim(rawA, cfg.TrimFraction)
	b := trim(rawB, cfg.TrimFraction)
	meanA, stdA := meanStd(a)
	meanB, stdB := meanStd(b)
	rawMeanA, _ := meanStd(rawA)
	rawMeanB, _ := meanStd(rawB)
	t, df := welch(a, b)
	p := studentTTwoSided(t, df)
	u, manP := mannWhitney(a, b)
	ci := bootstrapCI(a, b, cfg.Seed, cfg.BootstrapIterations)

	res := Result{
		N:            len(samples),
		SamplesA:     len(a),
		SamplesB:     len(b),
		MeanA:        time.Duration(meanA),
		MeanB:        time.Duration(meanB),
		RawMeanA:     time.Duration(rawMeanA),
		RawMeanB:     time.Duration(rawMeanB),
		MedianA:      time.Duration(median(a)),
		MedianB:      time.Duration(median(b)),
		StdA:         stdA,
		StdB:         stdB,
		WelchT:       t,
		WelchDF:      df,
		PValue:       p,
		CohensD:      cohensD(meanA, stdA, len(a), meanB, stdB, len(b)),
		ManU:         u,
		ManP:         manP,
		DiffCI95:     ci,
		LeakDetected: absf(t) >= cfg.Threshold,
		Threshold:    cfg.Threshold,
	}
	return res, nil
}

func absf(x float64) float64 {
	if x < 0 {
		return -x
	}
	return x
}
