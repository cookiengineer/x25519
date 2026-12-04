package lab

// SafeErrorObservable models a safe-error attack on a conditional operation.
// A fault injected into a dummy operation for a zero bit is masked; a fault in
// a real operation for a one bit changes the observable result.
//
// This is a teaching model, not a real hardware fault attack.
func SafeErrorObservable(secret uint8, bit int) bool {
	if bit < 0 || bit >= 8 {
		return false
	}
	return (secret>>bit)&1 == 1
}

// RecoverBitsFromSafeError recovers a secret byte from a safe-error oracle.
func RecoverBitsFromSafeError(oracle func(bit int) bool, bits int) uint8 {
	if bits <= 0 || bits > 8 {
		return 0
	}
	var secret uint8
	for bit := 0; bit < bits; bit++ {
		if oracle(bit) {
			secret |= 1 << bit
		}
	}
	return secret
}
