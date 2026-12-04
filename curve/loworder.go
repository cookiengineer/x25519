package curve

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"sort"
)

// LowOrderPoint describes an x-coordinate with small order on Curve25519 or
// its quadratic twist.
type LowOrderPoint struct {
	U     []byte
	UInt  *big.Int
	Order int
	Twist bool
	Point *Point
}

// Hex returns the canonical 32-byte little-endian encoding of U.
func (p LowOrderPoint) Hex() string { return hex.EncodeToString(p.U) }

func (p LowOrderPoint) String() string {
	kind := "curve"
	if p.Twist {
		kind = "twist"
	}
	return fmt.Sprintf("%s order=%d u=%s", kind, p.Order, p.Hex())
}

// KnownLowOrderU returns the well-known low-order u-coordinates used by
// libsodium and Wycheproof. Non-canonical encodings are intentionally not
// included here; see NonCanonicalVariants.
func KnownLowOrderU() [][]byte {
	hexes := []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	}
	out := make([][]byte, 0, len(hexes))
	for _, h := range hexes {
		b, err := hex.DecodeString(h)
		if err != nil {
			panic(err)
		}
		out = append(out, b)
	}
	return out
}

// NonCanonicalVariants returns publicly computable alternative encodings of u
// that X25519 treats as the same field element. Because X25519 masks bit 255
// before reducing modulo p, only values below 2^255 can be represented.
// Consequently u+p is an equivalent encoding only for very small u (u < 19).
func NonCanonicalVariants(u []byte) [][]byte {
	v := DecodeU(u)
	variants := [][]byte{EncodeU(v)}

	// Setting the high bit is always ignored by X25519.
	hi := append([]byte(nil), EncodeU(v)...)
	hi[31] |= 0x80
	variants = append(variants, hi)

	// Add multiples of p while the result still fits in 255 bits.
	p := FieldPrime()
	limit := new(big.Int).Lsh(big.NewInt(1), 255)
	for k := 1; ; k++ {
		w := new(big.Int).Add(v, new(big.Int).Mul(big.NewInt(int64(k)), p))
		if w.Cmp(limit) >= 0 {
			break
		}
		raw := make([]byte, 32)
		be := w.Bytes()
		for i := 0; i < len(be) && i < 32; i++ {
			raw[i] = be[len(be)-1-i]
		}
		variants = append(variants, raw)
	}
	return variants
}

// LowOrderPoints enumerates one representative per x-coordinate class of order
// dividing 8 on Curve25519 and order dividing 4 on its twist. A point and its
// negative share a u-coordinate and are represented once.
func LowOrderPoints() ([]LowOrderPoint, error) {
	var out []LowOrderPoint
	seen := make(map[string]bool)

	curveSeedU := mustBig("325606250916557431795983626356110631294008115727848805560023387167927233504")
	curveSeed, err := FromU(CurveE(), curveSeedU)
	if err != nil {
		return nil, err
	}
	for i := 0; i <= 8; i++ {
		q, err := curveSeed.ScalarMult(big.NewInt(int64(i)))
		if err != nil {
			return nil, err
		}
		if q.Infinity {
			continue
		}
		order, err := q.OrderOfPoint(8)
		if err != nil {
			return nil, err
		}
		key := fmt.Sprintf("c:%x", EncodeU(q.U()))
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, LowOrderPoint{
			U:     EncodeU(q.U()),
			UInt:  q.U(),
			Order: order,
			Twist: false,
			Point: q,
		})
	}

	twistSeed, err := findTwistOrder4Seed()
	if err != nil {
		return nil, err
	}
	for i := 0; i <= 4; i++ {
		q, err := twistSeed.ScalarMult(big.NewInt(int64(i)))
		if err != nil {
			return nil, err
		}
		if q.Infinity {
			continue
		}
		order, err := q.OrderOfPoint(4)
		if err != nil {
			return nil, err
		}
		key := fmt.Sprintf("t:%x", EncodeU(q.U()))
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, LowOrderPoint{
			U:     EncodeU(q.U()),
			UInt:  q.U(),
			Order: order,
			Twist: true,
			Point: q,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Twist != out[j].Twist {
			return !out[i].Twist
		}
		if out[i].Order != out[j].Order {
			return out[i].Order < out[j].Order
		}
		return out[i].Hex() < out[j].Hex()
	})
	return out, nil
}

func findTwistOrder4Seed() (*Point, error) {
	// The twist has order 4*L'. Multiplying any twist point by L' lands in
	// the 4-torsion. Search for a point that lands on an element of order 4.
	for i := int64(1); i < 10000; i++ {
		p, err := FromU(CurveTwist(), big.NewInt(i))
		if err != nil {
			continue
		}
		q, err := p.ScalarMult(TwistSubgroupOrder())
		if err != nil {
			return nil, err
		}
		if q.Infinity {
			continue
		}
		order, err := q.OrderOfPoint(4)
		if err != nil {
			return nil, err
		}
		if order == 4 {
			return q, nil
		}
	}
	return nil, fmt.Errorf("curve: could not find a twist point of order 4")
}
