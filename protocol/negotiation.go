package protocol

import "errors"

// KEMSuite identifies a negotiated key-establishment suite.
type KEMSuite string

const (
	// SuiteX25519 is classical X25519.
	SuiteX25519 KEMSuite = "x25519"
	// SuiteMLKEM768X25519 is the post-quantum/classical hybrid.
	SuiteMLKEM768X25519 KEMSuite = "mlkem768-x25519"
	// SuiteRawSharedSecret is a downgrade target that uses the raw X25519
	// output without a transcript-bound KDF.
	SuiteRawSharedSecret KEMSuite = "raw-x25519"
)

// Negotiate chooses the first offered suite that is also supported by the
// server. This is a deliberately simple negotiation model.
func Negotiate(offered, supported []KEMSuite) (KEMSuite, error) {
	for _, o := range offered {
		for _, s := range supported {
			if o == s {
				return o, nil
			}
		}
	}
	return "", errors.New("protocol: no mutually supported KEM suite")
}

// StripHybrid models a downgrade attacker that removes hybrid suites from the
// client's offer. The classical X25519 suite remains available.
func StripHybrid(offered []KEMSuite) []KEMSuite {
	out := make([]KEMSuite, 0, len(offered))
	for _, s := range offered {
		if s == SuiteMLKEM768X25519 {
			continue
		}
		out = append(out, s)
	}
	return out
}

// IsPostQuantum reports whether the suite includes a post-quantum component.
func IsPostQuantum(suite KEMSuite) bool {
	return suite == SuiteMLKEM768X25519
}
