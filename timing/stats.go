package timing

import (
	"math"
	"math/rand/v2"
	"sort"
	"time"
)

func meanStd(v []float64) (mean, std float64) {
	if len(v) == 0 {
		return 0, 0
	}
	for _, x := range v {
		mean += x
	}
	mean /= float64(len(v))
	for _, x := range v {
		d := x - mean
		std += d * d
	}
	if len(v) > 1 {
		std = math.Sqrt(std / float64(len(v)-1))
	}
	return mean, std
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	c := append([]float64(nil), v...)
	sort.Float64s(c)
	mid := len(c) / 2
	if len(c)%2 == 0 {
		return (c[mid-1] + c[mid]) / 2
	}
	return c[mid]
}

func trim(v []float64, fraction float64) []float64 {
	if len(v) < 10 || fraction <= 0 {
		return v
	}
	c := append([]float64(nil), v...)
	sort.Float64s(c)
	cut := int(float64(len(c)) * fraction)
	if cut < 1 {
		cut = 1
	}
	if len(c)-2*cut < 2 {
		return v
	}
	return c[cut : len(c)-cut]
}

func welch(a, b []float64) (t, df float64) {
	ma, sa := meanStd(a)
	mb, sb := meanStd(b)
	va := sa * sa / float64(len(a))
	vb := sb * sb / float64(len(b))
	den := math.Sqrt(va + vb)
	if den == 0 {
		if ma == mb {
			return 0, float64(len(a) + len(b) - 2)
		}
		if ma > mb {
			return math.Inf(1), float64(len(a) + len(b) - 2)
		}
		return math.Inf(-1), float64(len(a) + len(b) - 2)
	}
	t = (ma - mb) / den
	num := (va + vb) * (va + vb)
	denDF := 0.0
	if len(a) > 1 {
		denDF += va * va / float64(len(a)-1)
	}
	if len(b) > 1 {
		denDF += vb * vb / float64(len(b)-1)
	}
	if denDF == 0 {
		df = float64(len(a) + len(b) - 2)
	} else {
		df = num / denDF
	}
	return t, df
}

// StudentTTwoSidedP returns the two-sided p-value for a t statistic with df
// degrees of freedom.
func StudentTTwoSidedP(t, df float64) float64 { return studentTTwoSided(t, df) }

func studentTTwoSided(t, df float64) float64 {
	if math.IsNaN(t) {
		return 1
	}
	if math.IsInf(df, 0) || df <= 0 {
		return math.Erfc(math.Abs(t) / math.Sqrt2)
	}
	if t == 0 {
		return 1
	}
	x := df / (df + t*t)
	return regularizedIncompleteBeta(df/2, 0.5, x)
}

// regularizedIncompleteBeta implements I_x(a,b) with a continued fraction.
func regularizedIncompleteBeta(a, b, x float64) float64 {
	if x <= 0 {
		return 0
	}
	if x >= 1 {
		return 1
	}
	bt := math.Exp(lgamma(a+b) - lgamma(a) - lgamma(b) +
		a*math.Log(x) + b*math.Log1p(-x))
	if x < (a+1)/(a+b+2) {
		return bt * betaContinuedFraction(a, b, x) / a
	}
	return 1 - bt*betaContinuedFraction(b, a, 1-x)/b
}

func lgamma(x float64) float64 {
	v, _ := math.Lgamma(x)
	return v
}

func betaContinuedFraction(a, b, x float64) float64 {
	const (
		maxIter = 300
		epsilon = 3e-14
		fpMin   = 1e-300
	)
	qab := a + b
	qap := a + 1
	qam := a - 1
	c := 1.0
	d := 1 - qab*x/qap
	if math.Abs(d) < fpMin {
		d = fpMin
	}
	d = 1 / d
	h := d
	for m := 1; m <= maxIter; m++ {
		m2 := 2 * m
		aa := float64(m) * (b - float64(m)) * x / ((qam + float64(m2)) * (a + float64(m2)))
		d = 1 + aa*d
		if math.Abs(d) < fpMin {
			d = fpMin
		}
		c = 1 + aa/c
		if math.Abs(c) < fpMin {
			c = fpMin
		}
		d = 1 / d
		h *= d * c

		aa = -(a + float64(m)) * (qab + float64(m)) * x /
			((a + float64(m2)) * (qap + float64(m2)))
		d = 1 + aa*d
		if math.Abs(d) < fpMin {
			d = fpMin
		}
		c = 1 + aa/c
		if math.Abs(c) < fpMin {
			c = fpMin
		}
		d = 1 / d
		delta := d * c
		h *= delta
		if math.Abs(delta-1) < epsilon {
			break
		}
	}
	return h
}

func mannWhitney(a, b []float64) (u, p float64) {
	n1, n2 := len(a), len(b)
	if n1 == 0 || n2 == 0 {
		return 0, 1
	}
	type item struct {
		v     float64
		class int
	}
	all := make([]item, 0, n1+n2)
	for _, v := range a {
		all = append(all, item{v, 0})
	}
	for _, v := range b {
		all = append(all, item{v, 1})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].v < all[j].v })

	ranks := make([]float64, len(all))
	tieSum := 0.0
	for i := 0; i < len(all); {
		j := i + 1
		for j < len(all) && all[j].v == all[i].v {
			j++
		}
		avg := float64(i+1+j) / 2
		for k := i; k < j; k++ {
			ranks[k] = avg
		}
		t := float64(j - i)
		if t > 1 {
			tieSum += t*t*t - t
		}
		i = j
	}

	rankSumA := 0.0
	for i, it := range all {
		if it.class == 0 {
			rankSumA += ranks[i]
		}
	}
	u = rankSumA - float64(n1*(n1+1))/2
	mean := float64(n1*n2) / 2
	total := float64(n1 + n2)
	variance := float64(n1*n2) / 12 * (total + 1 - tieSum/(total*(total-1)))
	if variance <= 0 {
		return u, 1
	}
	z := (math.Abs(u-mean) - 0.5) / math.Sqrt(variance)
	if z < 0 {
		z = 0
	}
	return u, math.Erfc(z / math.Sqrt2)
}

func cohensD(ma, sa float64, na int, mb, sb float64, nb int) float64 {
	if na < 2 || nb < 2 {
		return 0
	}
	pooled := math.Sqrt((float64(na-1)*sa*sa + float64(nb-1)*sb*sb) / float64(na+nb-2))
	if pooled == 0 {
		if ma == mb {
			return 0
		}
		if ma > mb {
			return math.Inf(1)
		}
		return math.Inf(-1)
	}
	return (ma - mb) / pooled
}

func bootstrapCI(a, b []float64, seed uint64, iterations int) [2]time.Duration {
	if iterations <= 0 {
		iterations = 2000
	}
	rng := rand.New(rand.NewPCG(seed^0x5deece66d, seed^0x2545f4914f6cdd1d))
	diffs := make([]float64, iterations)
	for i := 0; i < iterations; i++ {
		diffs[i] = sampleMean(rng, a) - sampleMean(rng, b)
	}
	sort.Float64s(diffs)
	lo := diffs[int(0.025*float64(iterations))]
	hi := diffs[int(0.975*float64(iterations))]
	return [2]time.Duration{time.Duration(lo), time.Duration(hi)}
}

func sampleMean(rng *rand.Rand, v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	sum := 0.0
	for i := 0; i < len(v); i++ {
		sum += v[rng.IntN(len(v))]
	}
	return sum / float64(len(v))
}
