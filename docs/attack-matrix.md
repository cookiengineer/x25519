# X25519 attack matrix

Generated from `docs/attack-catalog.json` by `cmd/cataloggen`. Do not edit by hand.

| ID | Tier | Layer | Status | Severity | Title | Test |
|---|---:|---|---|---|---|---|
| `X25519-MATH-001` | 1 | math | proven | info | Group order, cofactor and base-point order | `TestX25519_MATH_001_GroupParameters` |
| `X25519-MATH-002` | 1 | math | proven | info | Twist order and twist safety | `TestX25519_MATH_002_Twist` |
| `X25519-MATH-013` | 1 | math | proven | info | Invalid-curve attacks are limited to the quadratic twist | `TestX25519_MATH_013_InvalidCurveLimitedToTwist` |
| `X25519-MATH-003` | 1 | math | proven | info | Scalar clamping and 251-bit scalar space | `TestX25519_MATH_003_Clamping` |
| `X25519-MATH-004` | 1 | math | proven | low | Low-order point classification | `TestX25519_MATH_004_LowOrder` |
| `X25519-MATH-005` | 1 | math | demonstrated | high | Zero shared secret from low-order input | `TestX25519_MATH_005_ZeroSharedSecret` |
| `X25519-MATH-006` | 1 | math | proven | medium | Non-canonical encodings and high-bit masking | `TestX25519_MATH_006_NonCanonical` |
| `X25519-MATH-007` | 1 | math | demonstrated | medium | Equivalent public keys via low-order addition | `TestX25519_MATH_007_EquivalentPublicKeys` |
| `X25519-MATH-008` | 1 | math | demonstrated | medium | Ed25519/Montgomery conversion and sign-bit aliasing | `TestX25519_MATH_008_EdwardsConversion` |
| `X25519-MATH-009` | 1 | math | proven | info | RFC 7748 and Wycheproof vectors | `TestX25519_MATH_009_RFC7748` |
| `X25519-MATH-010` | 1 | math | proven | info | Reference ladder differential and fuzz testing | `TestX25519_MATH_010_ReferenceLadder` |
| `X25519-MATH-011` | 1 | math | demonstrated | low | Private-key byte aliasing | `TestX25519_MATH_011_PrivateKeyAliasing` |
| `X25519-MATH-012` | 1 | math | demonstrated | medium | Reduced key space is brute-forceable | `TestX25519_MATH_012_ReducedKeySpace` |
| `X25519-IMPL-001` | 1 | implementation | demonstrated | medium | Legacy ScalarMult silently returns zero | `TestX25519_IMPL_001_LegacyScalarMult` |
| `X25519-IMPL-002` | 1 | implementation | demonstrated | high | Canonical low-order blocklist bypass | `TestX25519_IMPL_002_BlocklistBypass` |
| `X25519-IMPL-003` | 2 | implementation | demonstrated | medium | Proof of ownership transfers across equivalent public keys | `TestX25519_IMPL_003_EquivalentKeyProofReuse` |
| `X25519-IMPL-004` | 1 | implementation | demonstrated | high | nacl/box accepts low-order recipient keys | `TestX25519_IMPL_004_BoxLowOrder` |
| `X25519-IMPL-005` | 1 | implementation | mitigated | info | HPKE DHKEM(X25519) rejects low-order keys | `TestX25519_IMPL_005_HPKEDHKEM` |
| `X25519-IMPL-006` | 1 | implementation | mitigated | info | HPKE MLKEM768-X25519 rejects low-order X25519 components | `TestX25519_IMPL_006_HPKEHybrid` |
| `X25519-IMPL-007` | 1 | implementation | documented | info | TLS 1.3 X25519 integration | `TestX25519_IMPL_007_TLS13` |
| `X25519-IMPL-008` | 2 | implementation | documented | info | SSH curve25519-sha256 integration | `TestX25519_IMPL_008_SSH` |
| `X25519-IMPL-009` | 1 | lab | demonstrated | medium | Unclamped scalar leaks k mod 8 up to sign | `TestX25519_IMPL_009_UnclampedSmallSubgroup` |
| `X25519-IMPL-010` | 2 | lab | demonstrated | high | Invalid-curve attack on a generic Weierstrass toy | `TestX25519_IMPL_010_InvalidCurve` |
| `X25519-IMPL-011` | 2 | lab | demonstrated | medium | Toy fault injection and scalar recovery | `TestX25519_IMPL_011_FaultInjection` |
| `X25519-IMPL-012` | 2 | lab | demonstrated | low | Branch-trace and timing harness | `TestX25519_IMPL_012_BranchTrace` |
| `X25519-IMPL-013` | 1 | implementation | mitigated | info | crypto/ecdh rejects low-order points | `TestX25519_IMPL_013_ECDHRejectsLowOrder` |
| `X25519-IMPL-014` | 1 | implementation | mitigated | info | crypto/ecdh accepts non-canonical and twist inputs | `TestX25519_IMPL_014_ECDHAcceptsNonCanonical` |
| `X25519-PROTO-001` | 1 | protocol | demonstrated | critical | Unauthenticated ECDH is vulnerable to MITM | `TestX25519_PROTO_001_MITM` |
| `X25519-PROTO-002` | 1 | protocol | demonstrated | high | Static DH is vulnerable to key-compromise impersonation | `TestX25519_PROTO_002_KCI` |
| `X25519-PROTO-003` | 1 | protocol | demonstrated | high | Unknown key share from missing identity binding | `TestX25519_PROTO_003_UKS` |
| `X25519-PROTO-004` | 1 | protocol | demonstrated | medium | Unknown key share via equivalent public key | `TestX25519_PROTO_004_EquivalentKeyUKS` |
| `X25519-PROTO-005` | 1 | protocol | demonstrated | high | Low-order server key impersonation | `TestX25519_PROTO_005_LowOrderServer` |
| `X25519-PROTO-006` | 1 | protocol | demonstrated | high | Low-order client key predicts server session key | `TestX25519_PROTO_006_LowOrderClient` |
| `X25519-PROTO-007` | 1 | protocol | demonstrated | high | Ephemeral key reuse breaks forward secrecy | `TestX25519_PROTO_007_EphemeralReuse` |
| `X25519-PROTO-008` | 1 | protocol | demonstrated | medium | KDF without transcript binds keys across sessions | `TestX25519_PROTO_008_TranscriptBinding` |
| `X25519-PROTO-009` | 1 | protocol | demonstrated | medium | Missing role labels enable reflection | `TestX25519_PROTO_009_Reflection` |
| `X25519-PROTO-010` | 1 | protocol | demonstrated | high | Flawed hybrid combiner ignores the PQ component | `TestX25519_PROTO_010_FlawedHybridCombiner` |
| `X25519-PROTO-011` | 1 | protocol | demonstrated | medium | Ed25519/X25519 key reuse and sign-bit aliasing | `TestX25519_PROTO_011_KeyReuse` |
| `X25519-PROTO-012` | 1 | protocol | mitigated | info | HPKE base mode low-order recipient | `TestX25519_PROTO_012_HPKEBaseLowOrder` |
| `X25519-PROTO-013` | 1 | protocol | mitigated | info | Signed ephemeral ECDH mitigates MITM, KCI and UKS | `TestX25519_PROTO_013_SignedECDHMitigation` |
| `X25519-SIDE-001` | 2 | timing | demonstrated | medium | Per-step variable-time ladder leaks scalar bits | `TestE2E_SIDE_001_LeakyLadderBitRecovery` |
| `X25519-SIDE-002` | 2 | timing | demonstrated | medium | Total-time Hamming-weight leak reduces the key space | `TestE2E_SIDE_002_HammingWeightLeak` |
| `X25519-SIDE-003` | 2 | timing | demonstrated | medium | Secret-indexed window table leaks nibbles | `TestE2E_SIDE_003_WindowTableLookup` |
| `X25519-SIDE-004` | 2 | timing | demonstrated | high | Chosen-input timing oracle recovers the scalar | `TestE2E_SIDE_004_ChosenInputRecovery` |
| `X25519-SIDE-005` | 2 | timing | mitigated | info | Constant-time ladder negative control | `TestE2E_SIDE_005_ConstantTimeControl` |
| `X25519-SIDE-006` | 2 | timing | documented | info | Dudect-style measurement of crypto/ecdh X25519 | `TestE2E_SIDE_006_CryptoECDHDudect` |
| `X25519-SIDE-007` | 2 | timing | proven | info | Timing harness validation | `TestE2E_SIDE_007_HarnessValidation` |
| `X25519-RNG-001` | 1 | randomness | demonstrated | critical | Weak ephemeral RNG allows full session-key recovery | `TestE2E_RNG_001_WeakEphemeralRNG` |
| `X25519-RNG-002` | 1 | randomness | demonstrated | high | Fork or snapshot RNG reuse repeats session keys | `TestE2E_RNG_002_ForkSnapshotReuse` |
| `X25519-FAULT-001` | 2 | fault | demonstrated | high | Faulted zero-check re-enables low-order attacks | `TestE2E_FAULT_001_ZeroCheckBypass` |
| `X25519-FAULT-002` | 2 | fault | demonstrated | medium | Toy differential fault analysis recovers a scalar | `TestE2E_FAULT_002_ScalarFaultRecovery` |
| `X25519-PROTO-015` | 2 | protocol | demonstrated | high | Hybrid downgrade strips the post-quantum component | `TestE2E_PROTO_015_HybridDowngrade` |
| `X25519-PROTO-016` | 1 | protocol | demonstrated | medium | Cross-protocol key reuse and sign-bit alias | `TestE2E_PROTO_016_CrossProtocolKeyReuse` |
| `X25519-PROTO-017` | 2 | protocol | demonstrated | high | Key-share replay reuses a session key | `TestE2E_PROTO_017_KeyShareReplay` |
| `X25519-PROTO-018` | 2 | protocol | demonstrated | medium | Missing key confirmation hides a key mismatch | `TestE2E_PROTO_018_MissingKeyConfirmation` |
| `X25519-PROTO-019` | 2 | protocol | demonstrated | high | Raw shared-secret downgrade removes transcript separation | `TestE2E_PROTO_019_RawSharedSecretDowngrade` |
| `X25519-IMPL-015` | 2 | implementation | demonstrated | high | Generic invalid-curve fallback recovers a scalar | `TestE2E_IMPL_015_GenericInvalidCurve` |
| `X25519-IMPL-016` | 2 | implementation | demonstrated | high | Weak passphrase-derived private key | `TestE2E_IMPL_016_WeakPassphrase` |
| `X25519-MATH-014` | 1 | math | proven | info | No feasible classical primitive break | `TestE2E_MATH_014_PrimitiveBreakInfeasible` |
| `X25519-MATH-015` | 1 | math | proven | info | x-only invalid-curve attack is limited to the twist | `TestE2E_MATH_015_XOnlyInvalidCurve` |
| `X25519-MATH-016` | 1 | math | proven | low | Low-order x-only leak is bounded | `TestE2E_MATH_016_LowOrderLeakBound` |
| `X25519-SIDE-008` | 2 | timing | demonstrated | medium | Cache-line attack model on table-based implementations | `TestE2E_SIDE_008_CacheLineProbe` |
| `X25519-FAULT-003` | 2 | fault | demonstrated | high | Faulted scalar clamp exposes small-subgroup residues | `TestE2E_FAULT_003_ClampBypass` |
| `X25519-FAULT-004` | 2 | fault | demonstrated | medium | Safe-error oracle recovers scalar bits | `TestE2E_FAULT_004_SafeError` |
| `X25519-PROTO-020` | 2 | protocol | demonstrated | high | Key rotation/revocation failure accepts historical keys | `TestE2E_PROTO_020_KeyRotationFailure` |
| `X25519-PROTO-021` | 2 | protocol | documented | high | Harvest-now-decrypt-later against classical-only traffic | `TestE2E_PROTO_021_HarvestNowDecryptLater` |
| `X25519-IMPL-017` | 2 | implementation | demonstrated | low | Error behavior fingerprints X25519 implementations | `TestE2E_IMPL_017_ErrorOracleFingerprinting` |
| `X25519-IMPL-018` | 2 | implementation | demonstrated | medium | Key-type confusion accepts Ed25519 bytes as X25519 | `TestE2E_IMPL_018_KeyTypeConfusion` |
| `P256-MATH-001` | 1 | math | proven | info | P-256 group parameters and cofactor | `TestP256_MATH_001_Parameters` |
| `P256-MATH-002` | 1 | math | proven | info | SEC1 point encoding and validation | `TestP256_MATH_002_Encoding` |
| `P256-MATH-003` | 1 | math | proven | info | Reference arithmetic differential testing | `TestP256_MATH_003_Differential` |
| `P256-MATH-004` | 1 | math | proven | info | P-256 invalid coordinate handling | `TestP256_MATH_004_InvalidCoordinates` |
| `P256-IMPL-001` | 1 | implementation | mitigated | info | crypto/ecdh P-256 rejects invalid points | `TestP256_IMPL_001_ECDHValidation` |
| `P256-IMPL-002` | 1 | implementation | documented | info | P-256 ECDSA sign and verify integration | `TestP256_IMPL_002_ECDSA` |
| `P256-IMPL-003` | 1 | implementation | documented | info | TLS 1.3 P-256 integration | `TestP256_IMPL_003_TLS13` |
| `P256-IMPL-004` | 1 | implementation | mitigated | info | P-256 private scalar bounds | `TestP256_IMPL_004_ScalarBounds` |
| `P256-IMPL-005` | 1 | implementation | demonstrated | high | ECDSA nonce reuse recovers the P-256 private key | `TestP256_IMPL_005_NonceReuse` |
| `P256-IMPL-006` | 2 | implementation | demonstrated | high | Small-nonce bias recovers the P-256 private key | `TestP256_IMPL_006_SmallNonce` |
| `P256-IMPL-007` | 2 | implementation | demonstrated | high | Invalid-curve attack with P-256's a = -3 | `TestP256_IMPL_007_InvalidCurve` |
| `P256-IMPL-008` | 2 | implementation | demonstrated | high | Faulted ECDSA nonce recovers the P-256 private key | `TestP256_IMPL_008_FaultedNonce` |
| `P256-PROTO-001` | 1 | protocol | demonstrated | high | Unauthenticated P-256 ECDH is vulnerable to MITM | `TestP256_PROTO_001_MITM` |
| `P256-PROTO-002` | 1 | protocol | demonstrated | medium | ECDSA signature malleability on P-256 | `TestP256_PROTO_002_SignatureMalleability` |
| `P256-IMPL-009` | 2 | implementation | demonstrated | high | Partial-nonce leakage recovers the P-256 private key | `TestP256PartialNonceHNP` |
| `P256-SIDE-001` | 1 | timing | documented | info | P-256 ECDH key-pool timing diagnostic | `TestP256ECDHTiming` |
| `P256-SIDE-002` | 1 | timing | documented | info | P-256 ECDH Hamming-weight timing diagnostic | `TestP256ECDHWeightTiming` |
| `P256-SIDE-003` | 1 | timing | documented | info | P-256 ECDSA signing timing diagnostic | `TestP256ECDSATiming` |
