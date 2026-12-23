# `rattle-noise` — Security & Honest Trust Boundary

> **Research Artifact Warning:** `rattle-noise` is built with `anthropics/rattle`, which is an **unmaintained, unaudited research preview**. Do **not** deploy `rattle-noise` in security-critical production environments without independent auditing of the toolchain, proof kernel, and compiled machine code.

This document draws an explicit, honest line between:
1. Properties **machine-checked down to x86-64 machine bytes**,
2. Components in the **Trusted Computing Base (TCB)**, and
3. Threats and properties **explicitly out of scope**.

---

## 1. What IS Machine-Checked (Down to x86-64 Machine Bytes)

Subject to the TCB in §2, every `rattle_library` target in `crypto/` and `core/` is compiled with **zero FFI** and **zero `proved = False`**, and carries AnTT proofs through `x86-model` establishing:

| Property | Verification Scope |
| --- | --- |
| **Memory & bounds safety** | No out-of-bounds reads/writes, no null/dangling dereferences, no stack/buffer overflows on arbitrary `0..=65535+` byte inputs. |
| **Absence of panics & integer overflow** | Every primitive and protocol function is `#[total]` (`#[never_panics]` + terminating); limb arithmetic and length calculations never wrap unexpectedly. |
| **Nonce monotonicity & exhaustion rejection** | `CipherState` strictly increments `n` on authenticated operations, never wraps `n`, and rejects `n == 2^64 - 1` with `NonceExhausted`. `Rekey` never resets `n`. |
| **Atomic rollback on error** | Any `Err` in `decrypt_with_ad`, `decrypt_and_hash`, or `read_message` leaves the entire protocol state bit-for-bit identical to its pre-call state. |
| **Turn-order & post-split non-reuse** | Typestate transitions statically forbid out-of-order handshake calls and consume `HandshakeDone` by move on `split`/`into_transport`. |
| **Functional equivalence to AnTT twins** | Emitted x86-64 machine code refines the pure AnTT mathematical specifications of `ChaCha20-Poly1305`, `SHA-256`, `BLAKE2s`, `X25519`, `CipherState`, `SymmetricState`, and `HandshakeState`. |
| **Handshake Agreement** | Initiator and Responder executing `NN`, `NK`, `XX`, `IK`, or `IKpsk2` with matching preconditions derive identical `(c1, c2, h)` and deliver exact payloads. |
| **Transport Round-Trip** | Messages encrypted by a `TransportState` sender decrypt to the exact original plaintext on the peer's `TransportState` receiver with synchronized nonces. |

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
