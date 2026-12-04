# End-to-end tests

This directory contains narrative reproductions of the audit scenarios. They
use the same public `curve`, `lab`, `protocol` and `timing` packages as the rest
of the repository.

## File naming

Each test file is named after the catalog ID suffix:

| Catalog ID | File |
|---|---|
| `X25519-PROTO-004` | `proto_004_test.go` |
| `X25519-IMPL-018` | `impl_018_test.go` |
| `X25519-RNG-001` | `rng_001_test.go` |
| `X25519-FAULT-003` | `fault_003_test.go` |
| `X25519-MATH-014` | `math_014_test.go` |
| `X25519-SIDE-005` | `timing_005_test.go` |

The `SIDE` family uses the `timing_` filename prefix because these are the
timing/cache side-channel scenarios. Shared helpers live in `helpers_test.go`.

```bash
go test -v ./e2e-tests/...
# or run the full suite plus the verbose scenarios
./e2e-tests/run.sh
# or
make e2e
```

Timing scenarios:

```bash
make timing-fast    # fast attack scenarios, no crypto/ecdh measurement
make timing         # all scenarios, including crypto/ecdh measurement
make timing-ecdh    # only the crypto/ecdh dudect-style diagnostic
# fail locally if the Welch t-statistic exceeds 10
make timing-strict
```

## Scenarios

### Protocol and implementation

- `TestE2E_PROTO_001_UnauthenticatedECDH_MITM` — raw X25519 has no authentication.
- `TestE2E_PROTO_003_SignedECDH_UKS` — signed handshake works; missing identity binding
  produces an unknown key share.
- `TestE2E_PROTO_002_KCI` — static-DH key-compromise impersonation.
- `TestE2E_PROTO_004_EquivalentKeySubstitution` — equivalent key substitution.
- `TestE2E_PROTO_005_LowOrderZeroSecret` — low-order server key gives a known
  zero secret.
- `TestE2E_PROTO_009_Reflection` — reflection with missing direction labels.
- `TestE2E_PROTO_015_HybridDowngrade` — stripping the PQ component.
- `TestE2E_PROTO_016_CrossProtocolKeyReuse` — Ed25519/X25519 linkage and
  sign-bit alias.
- `TestE2E_PROTO_017_KeyShareReplay` — replayed key shares reuse a session key.
- `TestE2E_PROTO_018_MissingKeyConfirmation` — mismatched keys are not detected
  until traffic fails.
- `TestE2E_PROTO_019_RawSharedSecretDowngrade` — raw X25519 output removes
  transcript separation.
- `TestE2E_PROTO_020_KeyRotationFailure` — revoked historical keys remain valid.
- `TestE2E_PROTO_021_HarvestNowDecryptLater` — recorded classical traffic is
  decrypted by a simulated future quantum break.
- `TestE2E_IMPL_002_NonCanonicalBlocklistBypass` — canonical low-order blocklist
  bypass.
- `TestE2E_IMPL_015_GenericInvalidCurve` — invalid-curve fallback.
- `TestE2E_IMPL_016_WeakPassphrase` — offline dictionary attack.
- `TestE2E_IMPL_017_ErrorOracleFingerprinting` — implementation fingerprinting.
- `TestE2E_IMPL_018_KeyTypeConfusion` — Ed25519 bytes accepted as X25519.
- `TestE2E_IMPL_004_BoxLowOrder` — `nacl/box` to a low-order recipient key is decryptable
  by anyone.
- `TestE2E_IMPL_006_HPKEHybrid` — DHKEM(X25519) and MLKEM768-X25519 round trips and
  low-order rejection.

### Randomness

- `TestE2E_RNG_001_WeakEphemeralRNG` — 12-bit ephemeral seed recovered, session
  key derived.
- `TestE2E_RNG_002_ForkSnapshotReuse` — fork/snapshot RNG reuse repeats keys.

### Faults

- `TestE2E_FAULT_001_ZeroCheckBypass` — faulted zero-check accepts a low-order
  key.
- `TestE2E_FAULT_002_ScalarFaultRecovery` — toy differential fault recovery.
- `TestE2E_FAULT_003_ClampBypass` — faulted clamp exposes small-subgroup residues.
- `TestE2E_FAULT_004_SafeError` — safe-error oracle recovers scalar bits.

### Timing

- `TestE2E_SIDE_001_LeakyLadderBitRecovery` — per-step secret-bit recovery.
- `TestE2E_SIDE_002_HammingWeightLeak` — total-time Hamming-weight leak.
- `TestE2E_SIDE_003_WindowTableLookup` — secret-indexed table leak.
- `TestE2E_SIDE_004_ChosenInputRecovery` — noisy chosen-input key recovery.
- `TestE2E_SIDE_005_ConstantTimeControl` — fixed-work negative control.
- `TestE2E_SIDE_006_CryptoECDHDudect` — opt-in `crypto/ecdh` diagnostic.
- `TestE2E_SIDE_007_HarnessValidation` — A/A and A/B harness validation.
- `TestE2E_SIDE_008_CacheLineProbe` — Prime+Probe-style cache-line model.

### Limits

- `TestE2E_MATH_014_PrimitiveBreakInfeasible` — no feasible classical break.
- `TestE2E_MATH_015_XOnlyInvalidCurve` — x-only inputs are curve or twist.
- `TestE2E_MATH_016_LowOrderLeakBound` — x-only low-order leak is bounded.
