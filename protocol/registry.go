package protocol

import "bytes"

// KeyRegistry is a deliberately flawed key registry used to model a key
// rotation/revocation failure. Revoke records the revocation but Accepts does
// not consult it and still accepts any historically registered key.
type KeyRegistry struct {
	keys    map[string][][]byte
	revoked map[string]bool
}

// NewKeyRegistry creates an empty registry.
func NewKeyRegistry() *KeyRegistry {
	return &KeyRegistry{
		keys:    make(map[string][][]byte),
		revoked: make(map[string]bool),
	}
}

// Add registers a public key under an identity. Historical keys are retained.
func (r *KeyRegistry) Add(identity string, publicKey []byte) {
	r.keys[identity] = append(r.keys[identity], append([]byte(nil), publicKey...))
}

// Revoke marks an identity as revoked. This implementation contains the
// rotation bug: Accepts ignores the revocation set.
func (r *KeyRegistry) Revoke(identity string) {
	r.revoked[identity] = true
}

// Accepts reports whether publicKey is accepted for identity.
func (r *KeyRegistry) Accepts(identity string, publicKey []byte) bool {
	for _, stored := range r.keys[identity] {
		if bytes.Equal(stored, publicKey) {
			return true
		}
	}
	return false
}

// IsRevoked reports whether the identity was marked revoked. It exists so tests
// can show the inconsistency.
func (r *KeyRegistry) IsRevoked(identity string) bool {
	return r.revoked[identity]
}
