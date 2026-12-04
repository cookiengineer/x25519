package protocol

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
)

// LengthPrefix encodes each part with a 4-byte big-endian length, preventing
// transcript ambiguity.
func LengthPrefix(parts ...[]byte) []byte {
	var out []byte
	var lenBuf [4]byte
	for _, p := range parts {
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(p)))
		out = append(out, lenBuf[:]...)
		out = append(out, p...)
	}
	return out
}

// Transcript builds a length-prefixed transcript with a domain-separation
// label.
func Transcript(label string, parts ...[]byte) []byte {
	all := make([][]byte, 0, len(parts)+1)
	all = append(all, []byte(label))
	all = append(all, parts...)
	return LengthPrefix(all...)
}

// DeriveKey derives a key with HKDF-SHA256.
func DeriveKey(sharedSecret, salt []byte, info string, length int) ([]byte, error) {
	return hkdf.Key(sha256.New, sharedSecret, salt, info, length)
}

// HMACSHA256 returns HMAC-SHA256(key, msg).
func HMACSHA256(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}
