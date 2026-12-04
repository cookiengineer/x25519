package e2e_test

import (
	"github.com/cookiengineer/x25519/lab"
	"github.com/cookiengineer/x25519/timing"
	"testing"
	"time"
)

// TestE2E_SIDE_008_CacheLineProbe demonstrates X25519-SIDE-008 with a
// cache-line model.
func TestE2E_SIDE_008_CacheLineProbe(t *testing.T) {
	const secretIndex = 11
	table := lab.NewCacheLineTable()
	if len(table.Access(secretIndex)) != lab.CacheLineBytes {
		t.Fatal("unexpected cache line size")
	}

	noise := timing.Noise{
		GaussianSigma: 5 * time.Nanosecond,
		UniformJitter: 2 * time.Nanosecond,
	}
	traces := make([][]time.Duration, 100)
	for i := range traces {
		traces[i] = timing.Simulate(lab.CacheLineProbeTrace(secretIndex, 16), noise, uint64(i)+8000)
	}
	got := lab.RecoverCacheLineIndexFromTraces(traces)
	if got != secretIndex {
		t.Fatalf("recovered cache line %d, want %d", got, secretIndex)
	}
	t.Logf("recovered secret cache line %d from Prime+Probe-style timing model", got)
}
