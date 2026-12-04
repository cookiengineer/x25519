package lab

import "time"

// CacheLineBytes is the modelled cache-line size.
const CacheLineBytes = 64

// CacheLineTable is a table whose entries are one cache line in size. Go does
// not guarantee 64-byte heap alignment, so this is a timing model rather than
// a real physically aligned cache set.
type CacheLineTable struct {
	lines [16][]byte
}

// NewCacheLineTable creates a table with 16 cache-line-sized entries.
func NewCacheLineTable() *CacheLineTable {
	t := &CacheLineTable{}
	for i := range t.lines {
		t.lines[i] = make([]byte, CacheLineBytes)
		t.lines[i][0] = byte(i)
	}
	return t
}

// Access returns the cache line at index.
func (t *CacheLineTable) Access(index int) []byte {
	if index < 0 || index >= len(t.lines) {
		return nil
	}
	return t.lines[index]
}

// CacheLineDuration models a cache hit or miss.
func CacheLineDuration(index int, cached bool) time.Duration {
	if cached {
		return 10 * time.Nanosecond
	}
	return 100 * time.Nanosecond
}

// CacheLineProbeTrace models a Prime+Probe observation after a secret-indexed
// lookup: the secret line is cached (fast) and the others are misses (slow).
func CacheLineProbeTrace(secretIndex, probes int) []time.Duration {
	if probes <= 0 {
		probes = 16
	}
	out := make([]time.Duration, probes)
	for i := 0; i < probes; i++ {
		out[i] = CacheLineDuration(i, i == secretIndex)
	}
	return out
}

// RecoverCacheLineIndex returns the index with the smallest timing.
func RecoverCacheLineIndex(trace []time.Duration) int {
	if len(trace) == 0 {
		return -1
	}
	best := 0
	for i := 1; i < len(trace); i++ {
		if trace[i] < trace[best] {
			best = i
		}
	}
	return best
}

// RecoverCacheLineIndexFromTraces recovers the index from repeated noisy
// observations by taking the per-index median.
func RecoverCacheLineIndexFromTraces(traces [][]time.Duration) int {
	return RecoverCacheLineIndex(StepTraceBitMedians(traces))
}
