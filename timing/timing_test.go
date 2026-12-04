package timing_test

import (
	"math"
	"testing"
	"time"

	"github.com/cookiengineer/x25519/timing"
)

func TestComputeDetectsKnownShift(t *testing.T) {
	var samples []timing.Sample
	for i := 0; i < 200; i++ {
		samples = append(samples,
			timing.Sample{Class: 0, Duration: 100 * time.Microsecond},
			timing.Sample{Class: 1, Duration: 110 * time.Microsecond},
		)
	}
	res, err := timing.Compute(samples, timing.Config{Seed: 1, Threshold: 10})
	if err != nil {
		t.Fatal(err)
	}
	if !res.LeakDetected {
		t.Fatalf("expected leak, got t=%f p=%f", res.WelchT, res.PValue)
	}
	if res.PValue > 1e-6 {
		t.Fatalf("expected tiny p-value, got %g", res.PValue)
	}
	if math.Abs(res.CohensD) < 1 {
		t.Fatalf("expected large effect size, got %f", res.CohensD)
	}
}

func TestComputeAA(t *testing.T) {
	var samples []timing.Sample
	for i := 0; i < 200; i++ {
		samples = append(samples,
			timing.Sample{Class: 0, Duration: 100 * time.Microsecond},
			timing.Sample{Class: 1, Duration: 100 * time.Microsecond},
		)
	}
	res, err := timing.Compute(samples, timing.Config{Seed: 1, Threshold: 10})
	if err != nil {
		t.Fatal(err)
	}
	if res.LeakDetected {
		t.Fatalf("A/A test reported a leak: t=%f p=%f", res.WelchT, res.PValue)
	}
	if res.PValue < 0.99 {
		t.Fatalf("expected p near 1 for identical samples, got %g", res.PValue)
	}
}

func TestStudentTTwoSided(t *testing.T) {
	// Two-sided p-value for t=2, df=10 is approximately 0.073388.
	got := timing.StudentTTwoSidedP(2, 10)
	want := 0.073388
	if math.Abs(got-want) > 1e-4 {
		t.Fatalf("p(t=2, df=10) = %g, want ~%g", got, want)
	}
}

func TestMeasureOracleDetectsShift(t *testing.T) {
	oracle := func(in []byte) time.Duration {
		if in[0] == 0 {
			return 100 * time.Microsecond
		}
		return 115 * time.Microsecond
	}
	res, err := timing.MeasureOracle(oracle,
		[][]byte{{0}}, [][]byte{{1}},
		timing.Config{Samples: 200, Seed: 2, Warmup: 10, Threshold: 10},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !res.LeakDetected {
		t.Fatalf("expected oracle leak, got t=%f p=%f", res.WelchT, res.PValue)
	}
}

func TestMannWhitneySeparated(t *testing.T) {
	var samples []timing.Sample
	for i := 0; i < 20; i++ {
		samples = append(samples,
			timing.Sample{Class: 0, Duration: time.Duration(100+i) * time.Nanosecond},
			timing.Sample{Class: 1, Duration: time.Duration(1000+i) * time.Nanosecond},
		)
	}
	res, err := timing.Compute(samples, timing.Config{Seed: 1, Threshold: 10})
	if err != nil {
		t.Fatal(err)
	}
	if res.ManU != 0 {
		t.Fatalf("expected U=0 for fully separated samples, got %f", res.ManU)
	}
	if res.ManP > 1e-6 {
		t.Fatalf("expected tiny Mann-Whitney p-value, got %g", res.ManP)
	}
}

func TestSimulateDeterministic(t *testing.T) {
	in := []time.Duration{100 * time.Microsecond, 200 * time.Microsecond}
	noise := timing.Noise{GaussianSigma: 5 * time.Microsecond, UniformJitter: 2 * time.Microsecond}
	a := timing.Simulate(in, noise, 42)
	b := timing.Simulate(in, noise, 42)
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("simulation is not deterministic at %d: %v != %v", i, a[i], b[i])
		}
	}
}
