// Package testutil contains small helpers shared by the audit tests.
package testutil

import (
	"bytes"
	"encoding/hex"
	"io"
	"math/rand/v2"
	"testing"
)

// MustHex decodes s or fails the test.
func MustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("invalid hex %q: %v", s, err)
	}
	return b
}

// Hex encodes b as lowercase hexadecimal.
func Hex(b []byte) string { return hex.EncodeToString(b) }

// Equal reports whether a and b are equal.
func Equal(a, b []byte) bool { return bytes.Equal(a, b) }

// Reader returns a deterministic io.Reader for reproducible test inputs.
func Reader(seed uint64) io.Reader {
	return &deterministicReader{r: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))}
}

type deterministicReader struct {
	r *rand.Rand
}

func (d *deterministicReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(d.r.UintN(256))
	}
	return len(p), nil
}

// Bytes returns n deterministic pseudo-random bytes.
func Bytes(seed uint64, n int) []byte {
	b := make([]byte, n)
	_, _ = io.ReadFull(Reader(seed), b)
	return b
}
