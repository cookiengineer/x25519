# Timing analysis

This document describes the timing attack scenarios and the measurement
harness in `timing/`. The harness is deliberately conservative: it reports
effect sizes, p-values, confidence intervals and a leak flag, and it separates
simulated attack models from real wall-clock measurements.

## Threat models

Timing leakage can be observed at several levels:

- **Remote timing.** The attacker measures complete protocol operations over a
  network. Noise is high, but total-operation leaks (for example, Hamming
  weight) can survive.
- **Local process timing.** The attacker measures a scalar multiplication in a
  co-resident or instrumented process. Per-operation and per-step timing may be
  observable.
- **Fine-grained branch/trace observation.** The attacker observes branches,
  instruction counts, or per-iteration timings. This is the strongest model and
  is used for the per-step ladder scenario.
- **Cache and table observation.** The attacker infers secret table indices
  from cache state (Prime+Probe, Flush+Reload) or per-lookup timing. The window
  table scenario models the resulting leakage.

The repository does not implement real hardware cache-eviction attacks. It
models the information that such an attack exposes: `X25519-SIDE-003` covers a
per-lookup table model and `X25519-SIDE-008` covers a line-aligned Prime+Probe
timing model.

## Harness

`timing.Measure` and `timing.MeasureOracle` run two input classes and produce a
`timing.Result`.

Measurement controls:

- warm-up calls before measurement,
- random interleaving of classes,
- optional batching of multiple calls per sample,
- `runtime.LockOSThread` and `GOMAXPROCS(1)`,
- GC disabled during measurement,
- deterministic scheduling via a seed,
- trimmed means to limit scheduler and GC outliers.

Statistics:

- Welch t-statistic and Welch-Satterthwaite degrees of freedom,
- two-sided Student t p-value,
- Cohen's d effect size,
- Mann-Whitney U with tie correction as a non-parametric check,
- bootstrap 95% confidence interval for the mean difference,
- `LeakDetected` based on an absolute Welch t threshold (default 10).

`timing.Simulate` adds Gaussian noise, uniform jitter and quantization for
deterministic attack-model experiments.

## Scenarios

### X25519-SIDE-001 — per-step ladder bit recovery

`lab.LeakyLadderStepTrace` performs a different amount of work for each scalar
bit and records per-bit durations. The attacker averages repeated traces and
classifies each position. The e2e test recovers a representative 8-bit secret,
and a deterministic unit test covers every non-constant 8-bit scalar. All-zero
and all-one secrets require an explicit threshold because their traces have no
internal contrast.

This models fine-grained local observation of a variable-time ladder. It is not
a remote attack.

### X25519-SIDE-002 — Hamming-weight leak

`lab.DoubleAndAddCost` models a double-and-add loop where each set scalar bit
adds work. The total time reveals the Hamming weight of the scalar. For an
8-bit secret, the candidate space drops from 256 to `C(8,w)`. For weight 4,
that is 70 candidates.

The test adds Gaussian and uniform noise and still recovers the weight. This
demonstrates why total-time leaks are dangerous even when individual bits are
not observable.

### X25519-SIDE-003 — secret-indexed window table

`lab.LeakyWindowTableTrace` splits the secret into 4-bit windows and performs
table lookups whose entries have distinct costs. The reproducible e2e test uses
the deterministic `WindowTableDurations` model with Gaussian and uniform noise,
so the recovery result does not depend on the load of the test machine. The lab
also provides the real spin-based trace for local observation. The attacker
recovers each nibble by comparing the per-lookup timing against the table cost
model.

This models cache/table leakage. A real cache attack would use eviction sets and
a cache-timing primitive; the line-aligned `X25519-SIDE-008` model covers that
observation pattern, and the information recovered is the same.

### X25519-SIDE-004 — chosen-input recovery

`lab.ChosenInputCost` models an oracle whose cost contains a contribution from
each secret bit that is also set in the attacker's input. One-hot queries
therefore reveal each secret bit. The test adds noise and recovers the full
8-bit secret.

This is a model of an input-dependent branch or operation-count leak. It is also
a validation that the statistical harness can recover a key from noisy
observations.

### X25519-SIDE-005 — constant-time control

`lab.ConstantTimeStepTrace` performs the same work for every bit. The test
compares the timing spread of the leaky and constant-time traces. The leaky
trace has a large spread; the constant-time trace does not.

This is a negative control: it shows that the harness can distinguish a real
operation-count leak from a fixed-work implementation.

### X25519-SIDE-006 — `crypto/ecdh` diagnostic

The opt-in e2e test measures a fixed X25519 private key against a pool of random
private keys using `crypto/ecdh`. It reports t, p, Cohen's d and a bootstrap CI.
It does not fail by default.

A significant result would be a finding worth investigating. A non-significant
result does **not** prove constant-time behavior: the measurement may be too
noisy, the effect may be below the detection threshold, or the leak may require
a different observation channel.

Run it with:

```bash
make timing-ecdh
```

Strict local mode:

```bash
X25519_TIMING=1 X25519_TIMING_STRICT=1 go test -v ./e2e-tests/... -run TestE2E_SIDE
```

### X25519-SIDE-007 — harness validation

The harness is itself tested with:

- an A/A experiment where both classes come from the same distribution,
- an A/B experiment with a known mean shift.

The A/A false-positive rate must stay low, and the A/B detection rate must be
high. This catches broken statistics before they are used to make claims about
a cryptographic implementation.

### X25519-SIDE-008 — cache-line model

`lab.CacheLineProbeTrace` models a line-aligned secret-indexed table and a
Prime+Probe observation: the line used by the secret access is a cache hit and
the other lines are misses. The e2e test adds timing noise and recovers the
secret cache line.

This is not a hardware cache attack. It models the information that a real
Prime+Probe/Flush+Reload attack exposes. Reproducing actual eviction-set
behavior requires hardware-specific tooling outside a pure-Go unit test.

### P256-SIDE-001 — `crypto/ecdh.P256` key-pool diagnostic

`TestP256ECDHTiming` compares two disjoint pools of 64 P-256 private keys while
keeping the peer public key fixed. Using two pools keeps cache behavior
comparable; a fixed key versus a pool mostly measures cache reuse rather than
key-dependent timing.

### P256-SIDE-002 — `crypto/ecdh.P256` Hamming-weight diagnostic

`TestP256ECDHWeightTiming` compares low-Hamming-weight and high-Hamming-weight
P-256 private scalars. It targets the classic double-and-add leakage model.

### P256-SIDE-003 — `crypto/ecdsa` deterministic-signing diagnostic

`TestP256ECDSATiming` compares two disjoint pools of 64 ECDSA private keys with
RFC 6979 deterministic nonces (`Sign(nil, …)`). Deterministic nonces remove RNG
noise from the measurement.

All three P-256 diagnostics returned negative results in the local test
environment: no significant key-pool, Hamming-weight, or signing-time
difference was observed across the tested measurement and key seeds. This is
evidence of no detected leak, not proof of constant-time behavior.

The tests are opt-in:

```bash
make timing-p256          # report-only
make timing-p256-strict   # fail if the t threshold is exceeded
```

They can also be run directly:

```bash
P256_TIMING=1 go test -v ./attacks/implementation -run 'TestP256ECDH|TestP256ECDSA'
```

`P256_TIMING_SEED`, `P256_TIMING_SAMPLES`, and `P256_TIMING_KEY_SEED` override
the measurement schedule, sample count, and key pools for reproducibility.
`P256_TIMING_STRICT=1` enables the failure threshold.

## Interpreting results

- A large `|t|`, small p-value and large Cohen's d indicate a measurable timing
  difference.
- The bootstrap CI shows the uncertainty in the mean difference.
- Mann-Whitney U is a non-parametric cross-check when the distribution is not
  normal.
- Trimming reduces the influence of scheduler/GC outliers.
- Re-run on an idle machine; timing results are environment-dependent.
- Apply multiple-testing correction if you test many key hypotheses or bit
  positions. The bit-recovery tests use per-bit thresholds and deterministic
  model data; a real attack should use a corrected threshold.

## Mitigations

- Use a Montgomery ladder with a constant-time conditional swap.
- Keep field arithmetic, inversion and reduction constant time.
- Do not index tables with secret data; use masked selection or constant-time
  comb routines.
- Avoid secret-dependent branches in error handling and parsing.
- Use blinding where the protocol supports it.
- Review the compiled code and assembly, not just the source.
- Use dudect, ctgrind/Valgrind, or hardware-specific tools for production
  assurance.
- Treat the harness result as evidence, not proof.

## Reproduction

```bash
make timing-fast         # fast attack scenarios, no crypto/ecdh measurement
make timing              # all scenarios, including crypto/ecdh measurement
make timing-ecdh         # only the crypto/ecdh X25519 diagnostic
make timing-strict       # fail locally if the t threshold is exceeded
make timing-p256         # real P-256 ECDH/ECDSA diagnostics
make timing-p256-strict  # fail locally if the P-256 t threshold is exceeded
```

The simulated scenarios are deterministic. The real wall-clock measurements
are intentionally not part of `make audit`.
