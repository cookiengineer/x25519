package protocol

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
)

// HPKEDHKEMGenerateKey generates a DHKEM(X25519, HKDF-SHA256) key pair.
func HPKEDHKEMGenerateKey() (privateKey, publicKey []byte, err error) {
	kem := hpke.DHKEM(ecdh.X25519())
	priv, err := kem.GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	privBytes, err := priv.Bytes()
	if err != nil {
		return nil, nil, err
	}
	return privBytes, priv.PublicKey().Bytes(), nil
}

// HPKEDHKEMPublicKey parses a DHKEM(X25519) public key.
func HPKEDHKEMPublicKey(publicKey []byte) (hpke.PublicKey, error) {
	kem := hpke.DHKEM(ecdh.X25519())
	return kem.NewPublicKey(publicKey)
}

// HPKEDHKEMSeal encrypts msg to an X25519 HPKE recipient.
func HPKEDHKEMSeal(recipientPublic, info, msg []byte) ([]byte, error) {
	pk, err := HPKEDHKEMPublicKey(recipientPublic)
	if err != nil {
		return nil, err
	}
	return hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), info, msg)
}

// HPKEDHKEMOpen decrypts an X25519 HPKE ciphertext.
func HPKEDHKEMOpen(recipientPrivate, info, ciphertext []byte) ([]byte, error) {
	kem := hpke.DHKEM(ecdh.X25519())
	priv, err := kem.NewPrivateKey(recipientPrivate)
	if err != nil {
		return nil, err
	}
	return hpke.Open(priv, hpke.HKDFSHA256(), hpke.AES256GCM(), info, ciphertext)
}

// HPKEHybridGenerateKey generates an MLKEM768-X25519 hybrid key pair.
func HPKEHybridGenerateKey() (privateKey, publicKey []byte, err error) {
	kem := hpke.MLKEM768X25519()
	priv, err := kem.GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	privBytes, err := priv.Bytes()
	if err != nil {
		return nil, nil, err
	}
	return privBytes, priv.PublicKey().Bytes(), nil
}

// HPKEHybridPublicKey constructs an MLKEM768-X25519 public key from its two
// components. It is useful for injecting a chosen X25519 component.
func HPKEHybridPublicKey(pqPublic, x25519Public []byte) (hpke.PublicKey, error) {
	pq, err := mlkem.NewEncapsulationKey768(pqPublic)
	if err != nil {
		return nil, err
	}
	x, err := ecdh.X25519().NewPublicKey(x25519Public)
	if err != nil {
		return nil, err
	}
	return hpke.NewHybridPublicKey(pq, x)
}

// HPKEHybridSeal encrypts msg to an MLKEM768-X25519 recipient.
func HPKEHybridSeal(recipientPublic, info, msg []byte) ([]byte, error) {
	kem := hpke.MLKEM768X25519()
	pk, err := kem.NewPublicKey(recipientPublic)
	if err != nil {
		return nil, err
	}
	return hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), info, msg)
}

// HPKEHybridOpen decrypts an MLKEM768-X25519 HPKE ciphertext.
func HPKEHybridOpen(recipientPrivate, info, ciphertext []byte) ([]byte, error) {
	kem := hpke.MLKEM768X25519()
	priv, err := kem.NewPrivateKey(recipientPrivate)
	if err != nil {
		return nil, err
	}
	return hpke.Open(priv, hpke.HKDFSHA256(), hpke.AES256GCM(), info, ciphertext)
}
