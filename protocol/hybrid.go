package protocol

// FlawedX25519OnlyCombiner ignores the post-quantum component. A hybrid
// protocol using this combiner collapses to X25519.
func FlawedX25519OnlyCombiner(x25519Secret, pqSecret, context []byte) []byte {
	return append([]byte(nil), x25519Secret...)
}

// XORCombiner combines two secrets with XOR. It is included as a negative
// example: it is not a robust KEM combiner.
func XORCombiner(x25519Secret, pqSecret []byte) []byte {
	n := len(x25519Secret)
	if len(pqSecret) < n {
		n = len(pqSecret)
	}
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = x25519Secret[i] ^ pqSecret[i]
	}
	return out
}

// CorrectHybridCombiner hashes both secrets and binds the protocol context.
func CorrectHybridCombiner(x25519Secret, pqSecret, context []byte) ([]byte, error) {
	combined := LengthPrefix(x25519Secret, pqSecret, context)
	return DeriveKey(combined, nil, "hybrid-kem-combiner", 32)
}
