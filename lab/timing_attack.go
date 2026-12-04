package lab

import (
	"math"
	"sort"
	"sync"
	"time"

	"github.com/cookiengineer/x25519/timing"
)

var (
	spinMu   sync.Mutex
	spinSink uint64
)

// spin performs a deterministic amount of CPU work. It is used by the timing
// demonstrations to create measurable, secret-dependent workloads.
func spin(units int) {
	if units <= 0 {
		return
	}
	spinMu.Lock()
	defer spinMu.Unlock()
	x := spinSink + 0x9e3779b97f4a7c15
	for i := 0; i < units; i++ {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
	}
	spinSink ^= x
}

func measureSpin(units int) time.Duration {
	start := time.Now()
	spin(units)
	return time.Since(start)
}

// LeakyLadderStepTrace records a per-bit timing trace of a variable-time
// ladder. The cost of a bit depends on whether the corresponding secret bit is
// set. This models fine-grained local observation of a secret-dependent branch.
func LeakyLadderStepTrace(secret uint8, input uint8, repeats int) [][]time.Duration {
	if repeats <= 0 {
		repeats = 1
	}
	traces := make([][]time.Duration, repeats)
	for r := 0; r < repeats; r++ {
		trace := make([]time.Duration, 8)
		for bit := 0; bit < 8; bit++ {
			cost := 4000
			if (secret>>bit)&1 == 1 {
				cost += 12000
			}
			if (input>>bit)&1 == 1 {
				cost += 1500
			}
			trace[bit] = measureSpin(cost)
		}
		traces[r] = trace
	}
	return traces
}

// ConstantTimeStepTrace records a per-bit timing trace with the same work for
// every bit. It is the negative control for LeakyLadderStepTrace.
func ConstantTimeStepTrace(secret uint8, input uint8, repeats int) [][]time.Duration {
	_ = secret
	_ = input
	if repeats <= 0 {
		repeats = 1
	}
	traces := make([][]time.Duration, repeats)
	for r := 0; r < repeats; r++ {
		trace := make([]time.Duration, 8)
		for bit := 0; bit < 8; bit++ {
			trace[bit] = measureSpin(8000)
		}
		traces[r] = trace
	}
	return traces
}

// StepTraceBitAverages averages each bit position across all traces.
func StepTraceBitAverages(traces [][]time.Duration) []time.Duration {
	if len(traces) == 0 {
		return nil
	}
	width := len(traces[0])
	if width == 0 {
		return nil
	}
	sums := make([]float64, width)
	for _, trace := range traces {
		for i := 0; i < width && i < len(trace); i++ {
			sums[i] += float64(trace[i].Nanoseconds())
		}
	}
	out := make([]time.Duration, width)
	for i := range sums {
		out[i] = time.Duration(sums[i] / float64(len(traces)))
	}
	return out
}

// StepTraceBitMedians returns the median duration of each bit position across
// all traces. It is more robust to scheduler outliers than the mean.
func StepTraceBitMedians(traces [][]time.Duration) []time.Duration {
	if len(traces) == 0 {
		return nil
	}
	width := len(traces[0])
	if width == 0 {
		return nil
	}
	out := make([]time.Duration, width)
	vals := make([]time.Duration, len(traces))
	for i := 0; i < width; i++ {
		for r := range traces {
			if i < len(traces[r]) {
				vals[r] = traces[r][i]
			} else {
				vals[r] = 0
			}
		}
		out[i] = medianDuration(vals)
	}
	return out
}

// RecoverBitsFromStepTraceWithThreshold classifies each bit against an
// explicit timing threshold. It is useful when the base and set-bit costs are
// known, including all-zero and all-one secrets.
func RecoverBitsFromStepTraceWithThreshold(traces [][]time.Duration, bits int, threshold time.Duration) uint8 {
	medians := StepTraceBitMedians(traces)
	if len(medians) < bits || bits > 8 {
		return 0
	}
	var out uint8
	for i := 0; i < bits; i++ {
		if medians[i] > threshold {
			out |= 1 << i
		}
	}
	return out
}

// RecoverBitsFromStepTrace classifies each bit by comparing its median cost
// with the midpoint between the cheapest and most expensive bit positions. It
// requires contrast between zero and one bits; use
// RecoverBitsFromStepTraceWithThreshold when the costs are known, including the
// all-zero and all-one cases where no contrast exists.
func RecoverBitsFromStepTrace(traces [][]time.Duration, bits int) uint8 {
	medians := StepTraceBitMedians(traces)
	if len(medians) < bits || bits > 8 {
		return 0
	}
	lo, hi := medians[0], medians[0]
	for _, m := range medians[1:bits] {
		if m < lo {
			lo = m
		}
		if m > hi {
			hi = m
		}
	}
	if hi == lo {
		// All positions look identical: the trace alone cannot distinguish an
		// all-zero secret from an all-one secret. Callers that know the costs
		// should use RecoverBitsFromStepTraceWithThreshold.
		return 0
	}
	return RecoverBitsFromStepTraceWithThreshold(traces, bits, lo+(hi-lo)/2)
}

func medianDuration(v []time.Duration) time.Duration {
	if len(v) == 0 {
		return 0
	}
	c := append([]time.Duration(nil), v...)
	sort.Slice(c, func(i, j int) bool { return c[i] < c[j] })
	mid := len(c) / 2
	if len(c)%2 == 0 {
		return (c[mid-1] + c[mid]) / 2
	}
	return c[mid]
}

// HammingWeight returns the number of set bits in t.
func HammingWeight(t uint8) int {
	n := 0
	for t != 0 {
		n += int(t & 1)
		t >>= 1
	}
	return n
}

// DoubleAndAddCost is the total cost model for a double-and-add loop where each
// set scalar bit performs an extra operation.
func DoubleAndAddCost(secret uint8) time.Duration {
	return 100*time.Microsecond +
		time.Duration(HammingWeight(secret))*20*time.Microsecond
}

// LeakyDoubleAndAdd performs the same work as DoubleAndAddCost using real CPU
// spin loops. It is useful for a local measurement demonstration.
func LeakyDoubleAndAdd(secret uint8, input uint8) time.Duration {
	_ = input
	units := 8*1000 + HammingWeight(secret)*8000
	return measureSpin(units)
}

// RecoverHammingWeightFromDuration classifies a measured total time against the
// DoubleAndAddCost model.
func RecoverHammingWeightFromDuration(d time.Duration) int {
	base := 100 * time.Microsecond
	step := 20 * time.Microsecond
	if d <= base {
		return 0
	}
	w := int(math.Round(float64(d-base) / float64(step)))
	if w < 0 {
		return 0
	}
	if w > 8 {
		return 8
	}
	return w
}

// CandidatesWithHammingWeight enumerates all bit strings of the given length
// with the given Hamming weight.
func CandidatesWithHammingWeight(bits, weight int) []uint8 {
	if bits <= 0 || bits > 8 || weight < 0 || weight > bits {
		return nil
	}
	limit := 1 << bits
	var out []uint8
	for i := 0; i < limit; i++ {
		if HammingWeight(uint8(i)) == weight {
			out = append(out, uint8(i))
		}
	}
	return out
}

// WindowTableCosts returns the spin-unit costs for the 16 entries of the toy
// window lookup table.
func WindowTableCosts() []int {
	out := make([]int, 16)
	for i := range out {
		out[i] = 1000 + i*8000
	}
	return out
}

// WindowTableExpectedDurations returns the timing model for the 16 table
// entries. It is used by the deterministic recovery scenario.
func WindowTableExpectedDurations() []time.Duration {
	out := make([]time.Duration, 16)
	for i := range out {
		out[i] = 100*time.Microsecond + time.Duration(i)*20*time.Microsecond
	}
	return out
}

// WindowTableDurations returns the four per-nibble durations for a secret in
// the deterministic window-table model.
func WindowTableDurations(secret uint16) []time.Duration {
	expected := WindowTableExpectedDurations()
	out := make([]time.Duration, 4)
	for nibble := 0; nibble < 4; nibble++ {
		value := int((secret >> (4 * nibble)) & 0xf)
		out[nibble] = expected[value]
	}
	return out
}

// LeakyWindowTableTrace records per-nibble timings for a secret-indexed table
// lookup. The table index is the secret nibble; the table entries have distinct
// costs. Wall-clock recovery can be noisy on shared machines; the deterministic
// WindowTableDurations model is used by the reproducible attack test.
func LeakyWindowTableTrace(secret uint16, input uint16, repeats int) [][]time.Duration {
	_ = input
	if repeats <= 0 {
		repeats = 1
	}
	costs := WindowTableCosts()
	traces := make([][]time.Duration, repeats)
	for r := 0; r < repeats; r++ {
		trace := make([]time.Duration, 4)
		for nibble := 0; nibble < 4; nibble++ {
			value := int((secret >> (4 * nibble)) & 0xf)
			trace[nibble] = measureSpin(costs[value])
		}
		traces[r] = trace
	}
	return traces
}

// CalibrateSpinCosts measures the expected duration of each spin-unit cost.
func CalibrateSpinCosts(costs []int, repeats int) []time.Duration {
	if repeats <= 0 {
		repeats = 1
	}
	out := make([]time.Duration, len(costs))
	vals := make([]time.Duration, repeats)
	for i, cost := range costs {
		for r := 0; r < repeats; r++ {
			vals[r] = measureSpin(cost)
		}
		out[i] = medianDuration(vals)
	}
	return out
}

// RecoverWindowNibbles recovers a 16-bit secret from per-nibble traces using a
// calibrated table-cost model.
func RecoverWindowNibbles(traces [][]time.Duration, expected []time.Duration) uint16 {
	if len(traces) == 0 || len(expected) != 16 {
		return 0
	}
	medians := StepTraceBitMedians(traces)
	if len(medians) < 4 {
		return 0
	}
	var secret uint16
	for nibble := 0; nibble < 4; nibble++ {
		best := 0
		bestDiff := absDuration(medians[nibble] - expected[0])
		for i := 1; i < len(expected); i++ {
			diff := absDuration(medians[nibble] - expected[i])
			if diff < bestDiff {
				best = i
				bestDiff = diff
			}
		}
		secret |= uint16(best) << (4 * nibble)
	}
	return secret
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// ChosenInputCost is a timing model in which the attacker can choose an input
// mask and the cost contains a contribution from every set secret bit that is
// also set in the input.
func ChosenInputCost(secret uint8, input uint8) time.Duration {
	cost := 50 * time.Microsecond
	mask := secret & input
	for mask != 0 {
		if mask&1 == 1 {
			cost += 20 * time.Microsecond
		}
		mask >>= 1
	}
	return cost
}

// RecoverChosenInputSecret recovers a secret byte by querying one-hot inputs
// and testing whether each query is slower than the zero input.
func RecoverChosenInputSecret(oracle func(uint8) time.Duration, bits, samples int) uint8 {
	if bits <= 0 || bits > 8 {
		return 0
	}
	if samples <= 0 {
		samples = 200
	}
	var secret uint8
	for bit := 0; bit < bits; bit++ {
		oneHot := uint8(1 << bit)
		oracleBytes := func(in []byte) time.Duration { return oracle(in[0]) }
		res, err := timing.MeasureOracle(oracleBytes,
			[][]byte{{0}},
			[][]byte{{oneHot}},
			timing.Config{
				Samples:   samples,
				BatchSize: 1,
				Warmup:    10,
				Seed:      uint64(bit) + 1,
				Threshold: 3,
			},
		)
		if err != nil {
			continue
		}
		if res.MeanB > res.MeanA && res.PValue < 1e-4 {
			secret |= 1 << bit
		}
	}
	return secret
}
