# `rattle-noise` — Security & Honest Trust Boundary

> **Research Artifact Warning:** `rattle-noise` is built with `anthropics/rattle`, which is an **unmaintained, unaudited research preview**. Do **not** deploy `rattle-noise` in security-critical production environments without independent auditing of the toolchain, proof kernel, and compiled machine code.

This document draws an explicit, honest line between:
1. Properties **machine-checked down to x86-64 machine bytes**,
2. Components in the **Trusted Computing Base (TCB)**, and
3. Threats and properties **explicitly out of scope**.

---

## 1. What IS Machine-Checked (Proof Reach & Honest Scope Distinction)

Subject to the TCB in §2, `rattle-noise` passes all 3 jobs of [`.github/workflows/verify.yml`](../.github/workflows/verify.yml) with **zero `proved = False`**, **zero `unsafe`**, **zero `extern "C"`**, and **zero `sorry`/axioms**. We separate what is proved down to x86-64 machine bytes from what is proved at the AnTT protocol-model level and what is validated empirically:

### 1.1 Tier A — Proved Down to x86-64 Machine Bytes (`rattle-x86-verify` via `rattle-tools/setup-rattle@v1`)

All 4 `crypto/` crates (`chacha20poly1305`, `sha256`, `blake2s`, `x25519`), all 4 `core/` crates (`traits`, `cipher_state`, `symmetric_state`, `handshake_state`), `//toolchain/smoke`, and the compiled `//core/handshake_state:vector_cli` x86-64 ELF binary build green under `bazel build --keep_going //toolchain/smoke //crypto/... //core/...` with full Rattle + `x86-model` proof reach establishing:

| Property | Machine-Checked x86-64 Scope |
| --- | --- |
| **Memory & bounds safety** | No out-of-bounds reads/writes, no null/dangling dereferences, no stack/buffer overflows on arbitrary `0..=65535+` byte inputs across all library crates and the `vector_cli` ELF binary. |
| **Absence of panics & integer overflow** | Every primitive and protocol function is `#[total]` (`#[never_panics]` + terminating); all length arithmetic and nonlinear limb multiplications are proved overflow-free. |
| **Cryptographic limb invariants** | `Fe` 5×51-bit limb bounds (Curve25519 / X25519, `Fe::mul1_u128` / `Fe::mul5_u128`) and `Poly1305State` 5×26-bit limb bounds (`Poly1305State::mul1_u64` / `Poly1305State::mul5_u64`) are proved to stay within strict non-overflowing bounds throughout field arithmetic. |
| **Noise state, nonce & rollback contracts** | `CipherState` nonce monotonicity & `n == 2^64 - 1` (`NonceExhausted`) rejection, nonce-preserving `rekey()`, atomic state preservation on `decrypt_with_ad` / `decrypt_and_hash` / `read_message` failure, and linear typestate turn-order & post-split non-reuse (`HandshakeWrite`, `HandshakeRead`, `HandshakeDone::into_transport(self)`). |

### 1.2 Protocol-Level Mathematical Proofs (`antt-proofs/` — 120 / 120 Admitted, 0 Holes, 0 Axioms)

Machine-checked in standalone AnTT (`./toolchain/antt.sh check antt-proofs`, plus 105/105 declarations in `crypto/*/specs/Lib.antt` and 22/22 in `core/*/specs/Lib.antt`):

| Property | Standalone AnTT Scope |
| --- | --- |
| **Handshake Agreement** | Initiator and Responder executing `NN`, `NK`, `XX`, `IK`, or `IKpsk2` (including §9.2 PSK `e`-token `MixKey` and `<= 32` vs. `> 32` `initialize_symmetric`) with matching preconditions derive identical `(c1, c2, h)` and deliver exact payloads. |
| **Transport Round-Trip** | Messages encrypted by a `TransportState` sender decrypt to the exact original plaintext on the peer's `TransportState` receiver in both directions with synchronized nonces. |
| **State-machine invariants** | Turn-order soundness, post-split non-reuse, nonce monotonicity & exhaustion rejection, empty-key passthrough, and atomic rollback on error. |

### 1.3 Explicit Future Work (Empirically Validated Today)

- **Fiat-Crypto-scale limb-to-$\mathbb{N}$ algebraic equivalence of raw `.rt` crypto loops** (proving that the bit-level `.rt` loops for ChaCha20, Poly1305, SHA-256, BLAKE2s, and X25519 are propositionally equal to the pure mathematical RFC/FIPS functions in `specs/Lib.antt` and linked end-to-end into `antt-proofs/`) is **future work**.
- Today, functional correctness of the compiled `.rt` crypto and protocol code is validated empirically via:
  1. Direct execution of the compiled x86-64 Rattle ELF binary (`bazel-bin/core/handshake_state/vector_cli`) against `vector-check --external` in CI.
  2. **26 / 26** RFC/FIPS primitive KATs (SHA-256, BLAKE2s-256, X25519 incl. low-order all-zero rejection, ChaCha20-Poly1305 incl. tamper rejection).
  3. **10 / 10** official Noise Rev. 34 handshake & transport vectors across all 5 patterns × `{SHA256, BLAKE2s}`.
  4. **6 / 6** bidirectional live localhost TCP interoperability sessions against Rust's `snow` (`XX` SHA-256, `XX` BLAKE2s, `IKpsk2` BLAKE2s).

---

## 2. Trusted Computing Base (TCB)

The proofs above are **conditional** on the soundness of the following unverified components:

1. **Rattle Compiler Frontend (`rattle` -> MIR):** Per `anthropics/rattle`, the surface-language lowering from Rattle source to Mid-level Intermediate Representation (MIR) is **trusted** (best-effort) and outside the automated proof chain. A bug in frontend lowering could cause the proved MIR semantics to diverge from intended source semantics.
2. **AnTT Proof Assistant Kernel:** AnTT's Cubical type-checker and proof-checking kernel are unaudited research software. A soundness bug in the kernel could accept an invalid proof.
3. **Formal x86-64 / Linux Model (`x86-model`):** Machine-code proofs terminate at an executable formal model of x86-64 instructions and Linux process semantics. While extensively tested, `x86-model` is a mathematical abstraction, not a formal proof of physical Intel or AMD silicon, microcode, or the Linux kernel.
4. **Build, Link, and Execution Environment:** Bazel, system linker/ELF loader, OS kernel, and physical hardware are trusted.
5. **Specification Transcription Fidelity:** The AnTT mathematical twins are transcribed from English/pseudocode specifications (Noise Protocol Framework Rev. 34, RFC 8439, FIPS 180-4, RFC 7693, RFC 7748). A transcription error shared by both the Rattle code and the AnTT twin would not be caught by the equivalence proof alone. We mitigate this empirically via official Known-Answer Tests (KATs) and live interoperability testing against Rust's `snow` implementation in `interop/`.

---

## 3. Explicitly Out of Scope (NOT Proved)

The following security properties are **not** formally proved by `rattle-noise`:

1. **Microarchitectural & Physical Side Channels:**
   - Although the cryptographic primitives (`ChaCha20-Poly1305`, `X25519` Montgomery ladder, tag comparison) are *engineered* using branchless, secret-independent control flow and memory access patterns, **constant-time execution is NOT formally proved** at the MIR, `x86-model`, or physical CPU level.
   - Cache timing, branch-predictor state, speculative execution (Spectre/Meltdown), frequency scaling, power, and electromagnetic side channels are out of scope.
2. **Computational Cryptographic Security:**
   - Our AnTT proofs establish *functional correctness*, *algebraic commutativity*, and *protocol agreement*—not computational security reductions (IND-CPA, INT-CTXT, PRF, CDH/DDH) or symbolic Dolev-Yao secrecy proofs (the domain of ProVerif, Tamarin, or CryptoVerif).
3. **Randomness / Entropy & Key Management:**
   - Because `rattle-noise` is Sans-I/O, ephemeral keys, static keys, and PSKs are supplied by the host application. Weak CSPRNG entropy, nonce/ephemeral reuse across sessions, or key storage compromises are outside `rattle-noise`'s boundary.
4. **Key Zeroization Against Memory Remanence:**
   - Best-effort clearing of temporary secrets and unauthenticated decrypt buffers is implemented in code, but physical DRAM remanence, swap/core dumps, and microarchitectural register-file/cache persistence are not formally proved.
5. **Network Framing, DoS, and Application-Layer Replay:**
   - Length-prefix framing (e.g. 2-byte big-endian TCP framing), connection timeouts, rate limiting, and protection against replaying initial 1-RTT (`IK`) handshake messages across stateless server restarts must be handled by the host application.
