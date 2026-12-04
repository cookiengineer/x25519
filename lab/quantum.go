package lab

// FutureQuantumBreak models a future quantum attacker that has recovered a
// recorded X25519 private key. It is not a break of X25519 today; it exists to
// demonstrate the harvest-now-decrypt-later scenario.
func FutureQuantumBreak(recordedPrivateKey []byte) []byte {
	return append([]byte(nil), recordedPrivateKey...)
}
