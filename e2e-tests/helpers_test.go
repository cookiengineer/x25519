package e2e_test

import "time"

func averageDuration(v []time.Duration) time.Duration {
	if len(v) == 0 {
		return 0
	}
	var sum time.Duration
	for _, d := range v {
		sum += d
	}
	return sum / time.Duration(len(v))
}

func durationMean(v []time.Duration) time.Duration { return averageDuration(v) }

func durationSpread(v []time.Duration) time.Duration {
	if len(v) == 0 {
		return 0
	}
	min, max := v[0], v[0]
	for _, d := range v[1:] {
		if d < min {
			min = d
		}
		if d > max {
			max = d
		}
	}
	return max - min
}
