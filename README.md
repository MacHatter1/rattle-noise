# `rattle-noise`

[![Verify rattle-noise](https://github.com/MacHatter1/rattle-noise/actions/workflows/verify.yml/badge.svg)](https://github.com/MacHatter1/rattle-noise/actions/workflows/verify.yml)

A **pure-Rattle, Sans-I/O** implementation of the [Noise Protocol Framework (Revision 34)](https://noiseprotocol.org/noise.html), verified in [AnTT](https://github.com/anthropics/rattle) and compiled down to verified x86-64 machine code (`x86-model`) — with **zero FFI (`extern "C"`)**, **zero `unsafe`**, and **zero `proved = False`**.

> **Research Artifact:** `anthropics/rattle` is an unmaintained, unaudited research preview. Do **not** deploy `rattle-noise` in security-critical production systems. See [docs/SECURITY.md](docs/SECURITY.md) for the complete trust boundary.

---

## Overview

`rattle-noise` implements all cryptographic primitives and every layer of the Noise Protocol Framework from scratch in pure Rattle (`.rt`) with companion AnTT specifications and proofs (`.antt`):

- **Zero FFI / Zero `unsafe` / Heap-Free Core:** Pure Sans-I/O state machines (`CipherState`, `SymmetricState`, `HandshakeState`, `TransportState`) operating on caller-supplied buffers bounded by `MAX_MESSAGE_LEN = 65535`.
- **Linear Typestate API:** Turn order (`HandshakeWrite` / `HandshakeRead`) and post-split non-reuse (`HandshakeDone::into_transport(self)`) are enforced at compile time.
- **Full Noise Rev. 34 Semantics:** Empty-key passthrough, `n == u64::MAX` nonce exhaustion rejection, nonce-preserving `rekey()`, atomic rollback on `decrypt_with_ad` / `decrypt_and_hash` / `read_message` failure (§5.2), 2-output vs. 3-output HKDF, §9.2 PSK `e`-token `MixKey`, unconditional prologue mixing, and the `<= 32` zero-pad vs. `> 32` hash `protocol_name` boundary.

### Supported Handshake Patterns & Cipher Suites

Patterns: **`NN`**, **`NK`**, **`XX`**, **`IK`**, **`IKpsk2`**

| Cipher Suite | Name Length | `InitializeSymmetric` |
| --- | ---: | --- |
| `Noise_NN_25519_ChaChaPoly_SHA256` | 32 B | Zero-padded (`<= 32`) |
| `Noise_NK_25519_ChaChaPoly_SHA256` | 32 B | Zero-padded (`<= 32`) |
| `Noise_XX_25519_ChaChaPoly_SHA256` | 32 B | Zero-padded (`<= 32`) |
| `Noise_IK_25519_ChaChaPoly_SHA256` | 32 B | Zero-padded (`<= 32`) |
| `Noise_XX_25519_ChaChaPoly_BLAKE2s` | 33 B | Hashed (`> 32`) |
| `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` | 37 B | Hashed (`> 32`) |

---

## Repository Layout

```text
rattle-noise/
├── crypto/
│   ├── chacha20poly1305/   # RFC 8439 ChaCha20-Poly1305 AEAD (.rt + specs/ + proofs/)
│   ├── sha256/             # FIPS 180-4 SHA-256
│   ├── blake2s/            # RFC 7693 BLAKE2s-256
│   └── x25519/             # RFC 7748 Curve25519 Montgomery ladder DH
├── core/
│   ├── traits/             # Cipher, Hash, Dh traits, NoiseError, generic HMAC & HKDF
│   ├── cipher_state/       # Noise §5.1 CipherState
│   ├── symmetric_state/    # Noise §5.2 SymmetricState
│   └── handshake_state/    # Noise §5.3/§7/§9 HandshakeState, TransportState, 6 suites, vector_cli
├── antt-proofs/            # Standalone AnTT protocol formalization (120/120 declarations)
├── interop/                # Empirical ground-truth KATs, Rust snow TCP peer, .rt harness & benchmarks
├── toolchain/              # Native AnTT wrapper (antt.sh), audit.sh, smoke crates
├── docs/                   # DESIGN.md (architecture & VO-1..VO-7) and SECURITY.md (trust boundary)
└── .github/workflows/      # verify.yml — x86-64-v3 Linux Bazel + x86-model CI workflow
```

---

## Verification Results

### 1. CI Verification & Proof Reach (`verify.yml` — All 3 Jobs Passing)

| Check / CI Job | Status | Scope & Proof Reach |
| --- | --- | --- |
| **`rattle-x86-verify`** (x86-64-v3 Linux via `rattle-tools/setup-rattle@v1`) | **PASS** | `bazel build --keep_going //toolchain/smoke //crypto/... //core/...` — all 4 `crypto/` crates (`chacha20poly1305`, `sha256`, `blake2s`, `x25519`), all 4 `core/` crates (`traits`, `cipher_state`, `symmetric_state`, `handshake_state`), `//toolchain/smoke`, and the `//core/handshake_state:vector_cli` x86-64 ELF binary verified down to x86-64 machine bytes (`x86-model`) with zero `proved = False`, zero `unsafe`, zero `extern "C"`, and zero `sorry`/axioms. Also executes the compiled x86-64 ELF binary (`bazel-bin/core/handshake_state/vector_cli`) directly against `vector-check --external` in CI. |
| **`antt-proofs`** (`noise_proto` + crate specs) | **PASS** | **120 / 120 admitted** in `antt-proofs/` (`Types`: 21, `CipherState`: 24, `SymmetricState`: 17, `HandshakeState`: 58) + **105 / 105 admitted** in `crypto/*/specs/Lib.antt` + **22 / 22 admitted** in `core/*/specs/Lib.antt` (0 rejected, 0 holes, 0 axioms). Proves nonce monotonicity & exhaustion, atomic rollback, turn-order soundness, post-split non-reuse, **Handshake Agreement** for all 5 patterns (`NN`, `NK`, `XX`, `IK`, `IKpsk2`), and **Transport Round-Trip** in both directions. |
| **`hygiene-and-interop`** (`./toolchain/audit.sh --include-smoke` + `interop/`) | **PASS** | 13 `.rt`, 28 `.antt`, 9 `BUILD.bazel` files scanned: **0** `proved = False`, **0** axioms/postulates, **0** holes, **0** `unsafe`/FFI; `vector-check`, `cargo test`, and `cargo clippy --all-targets -- -D warnings` all green. |

### 2. Empirical Ground-Truth & Interop Testing (Compiled x86-64 ELF & `.rt` Sources)

In addition to executing the compiled x86-64 Rattle ELF binary (`bazel-bin/core/handshake_state/vector_cli`) directly against `vector-check --external` in CI, `interop/` runs the pure-Rattle `.rt` implementations (`crypto/*/src/lib.rt` and `core/*/src/*.rt`) via a mechanical contract-stripping harness (`interop/build.rs`) with zero algorithmic edits:

- **26 / 26 RFC & FIPS Primitive KATs:** 7/7 FIPS 180-4 SHA-256, 7/7 RFC 7693 BLAKE2s-256, 7/7 RFC 7748 X25519 (including low-order all-zero DH rejection), 5/5 RFC 8439 ChaCha20-Poly1305 AEAD (including tamper rejection & output zeroization).
- **10 / 10 Official Noise Rev. 34 Vectors:** Byte-for-byte match on every handshake message, `handshake_hash`, and transport message across `NN`, `NK`, `XX`, `IK`, `IKpsk2` × `{SHA256, BLAKE2s}` (plus 12/12 verified on `snow`).
- **6 / 6 Bidirectional Live TCP Interop Sessions (`.rt` ↔ Rust `snow`):** Both `.rt` initiator ↔ `snow` responder and `snow` initiator ↔ `.rt` responder verified over localhost TCP for `Noise_XX_25519_ChaChaPoly_SHA256`, `Noise_XX_25519_ChaChaPoly_BLAKE2s`, and `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`.
- **Adversarial & Boundary Suite:** Tampered AEAD tags with atomic state preservation, replayed & out-of-order packets, `65536`/`65520`-byte oversized rejections, `0`-byte payloads, `n == u64::MAX` exhaustion, `rekey()` on empty key & nonce-preserving `rekey()`, low-order X25519 rejection, wrong turn-order, and premature `into_transport`.
- **Test & Lint Verdict:** `cargo test --offline` — **19 passed, 0 failed** (`interop_tests`: 10/10, `rattle_rt_tests`: 9/9); `cargo clippy --offline --all-targets -- -D warnings` — **0 warnings**.

---

## Performance (`rattle-rt` vs. Rust `snow`)

Measured with `cargo run --release --offline --bin bench-rattle-vs-snow` on Apple Silicon (pure-Rattle `.rt` sources compiled in release mode vs. `snow v0.9.7`):

| Benchmark | `rattle-rt` | Rust `snow` | Ratio |
| --- | ---: | ---: | ---: |
| `Noise_XX_25519_ChaChaPoly_SHA256` handshake (500 iters) | **227.1 µs** | 163.7 µs | 1.39× |
| `Noise_XX_25519_ChaChaPoly_BLAKE2s` handshake (500 iters) | **226.4 µs** | 228.2 µs | 0.99× |
| `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` handshake (500 iters) | **340.8 µs** | 262.6 µs | 1.30× |
| Transport encrypt+decrypt (1 KiB, 20k msgs) | **202.6 MB/s** | 219.8 MB/s | 0.92× |
| Transport encrypt+decrypt (16 KiB, 4k msgs) | **240.2 MB/s** | 338.9 MB/s | 0.71× |

---

## Honest Verification & Trust Boundary

Full details live in [docs/DESIGN.md](docs/DESIGN.md) (module contracts & Gate 2 obligations `VO-1`–`VO-7`) and [docs/SECURITY.md](docs/SECURITY.md) (security boundary).

- **Tier A — Proved down to x86-64 machine bytes ([`.github/workflows/verify.yml`](.github/workflows/verify.yml) `rattle-x86-verify`):**
  - `#[total]` / `#[never_panics]`, memory/bounds safety, integer-overflow freedom, `Fe` 5×51-bit (X25519) & `Poly1305State` 5×26-bit limb-bound invariants, and Noise state/nonce/rollback contracts across all 4 `crypto/` crates, all 4 `core/` crates, `//toolchain/smoke`, and the `//core/handshake_state:vector_cli` x86-64 ELF binary (zero `proved = False`, zero `unsafe`, zero `extern "C"`, zero `sorry`/axioms).
  - The compiled x86-64 ELF binary (`bazel-bin/core/handshake_state/vector_cli`) is executed directly against `vector-check --external` in CI.
- **Protocol-Level AnTT Proofs (`antt-proofs/`, 120 / 120 admitted, 0 holes, 0 axioms):**
  - Full Noise Rev. 34 Handshake Agreement (`NN`, `NK`, `XX`, `IK`, `IKpsk2`), Transport Round-Trip (both directions), turn-order soundness, post-split non-reuse, nonce monotonicity & exhaustion rejection, and atomic rollback — checked both locally (`./toolchain/antt.sh check antt-proofs`) and in CI.
- **Explicit Future Work (Empirically Validated Today):**
  - Fiat-Crypto-scale limb-to-$\mathbb{N}$ algebraic equivalence of raw `.rt` crypto loops is not yet formally linked to the `.rt` implementations; today it is validated empirically via 26/26 RFC/FIPS primitive KATs, 10/10 Noise Rev. 34 vectors, compiled x86-64 ELF `vector-check --external`, and 6/6 bidirectional live TCP interop sessions against Rust `snow`.
- **Trusted Computing Base & Out of Scope:**
  - The Rattle→MIR frontend, AnTT kernel, `x86-model` (vs. physical silicon), and spec transcription fidelity are in the TCB.
  - Microarchitectural side channels (CPU cache timing, speculative execution), computational security reductions (IND-CPA / CDH), host CSPRNG entropy, and network framing/DoS are **not** formally proved.

---

## Reproducing Locally

```bash
# 1. Static audit (zero proved = False, zero axioms, zero holes, zero unsafe/FFI)
./toolchain/audit.sh --include-smoke

# 2. Machine-check all 120 standalone AnTT protocol theorems (0 rejected, 0 holes)
./toolchain/antt.sh check antt-proofs

# 3. Run all primitive KATs, Noise Rev. 34 vectors, adversarial tests, and live snow TCP interop
(cd interop && cargo test --offline)
(cd interop && cargo run --offline --bin vector-check)

# 4. Run release benchmarks (rattle-rt vs. snow)
(cd interop && cargo run --release --offline --bin bench-rattle-vs-snow)
```

On an **x86-64-v3 Linux** machine with bootstrapped `rattle` and Bazel `9.3.1` (see `toolchain/README.md` and `.github/workflows/verify.yml`):

```bash
bazel build //crypto/... //core/...
```
