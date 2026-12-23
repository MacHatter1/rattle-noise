# `rattle-noise` — Technical Architecture & Formal Specification Blueprint

**Target Protocol:** Noise Protocol Framework, Revision 34 (2018-07-11)  
**Implementation Language:** Pure Rattle (`anthropics/rattle`), Sans-I/O, zero FFI, zero `proved = False`  
**Verification Target:** End-to-end AnTT proofs carried through `x86-model` down to emitted x86-64 machine bytes  

---

## 1. Design Principles & Non-Functional Invariants

1. **Pure Sans-I/O & Deterministic Core:** No sockets, no filesystem, no wall-clock time, no OS RNG syscalls, and zero FFI inside `crypto/` or `core/`. Ephemeral keys, static keys, PSKs, prologues, and byte buffers are injected explicitly by callers so every transition is a pure, deterministic state transformation amenable to functional specification in AnTT.
2. **Heap-Free, Bounded-Memory State:** Every Noise state (`CipherState`, `SymmetricState`, `HandshakeState`, `TransportState`) has a small, statically known size. Message encryption/decryption operates on caller-supplied slices/buffers bounded by `MAX_MESSAGE_LEN = 65535`, eliminating allocator failure modes and making atomic rollback trivial via stack-allocated staging copies.
3. **Zero `proved = False` Policy:** Every `rattle_library` target in `crypto/` and `core/` must build with full AnTT proof checking and `x86-model` machine-code verification enabled. No `sorry`, no unproved axioms, and no `proved = False` escape hatches are permitted in production library targets.
4. **Parallel-Worker Friendly Decomposition:** Each cryptographic primitive and each Noise layer lives in its own isolated directory and Bazel package with frozen trait/type boundaries so multiple workers can implement and verify modules concurrently with zero file collisions.

---

## 2. Supported Cipher Suites & Handshake Patterns

All 6 target suites from the interoperability matrix (`interop/vectors/`):

| Protocol Name | Byte Length | `InitializeSymmetric` Rule | Pattern | DH | Cipher | Hash |
| --- | ---: | --- | --- | --- | --- | --- |
| `Noise_NN_25519_ChaChaPoly_SHA256` | 32 | Zero-pad (`<= 32`, 0 pad bytes) | `NN` | X25519 | ChaChaPoly | SHA-256 |
| `Noise_NK_25519_ChaChaPoly_SHA256` | 32 | Zero-pad (`<= 32`, 0 pad bytes) | `NK` | X25519 | ChaChaPoly | SHA-256 |
| `Noise_XX_25519_ChaChaPoly_SHA256` | 32 | Zero-pad (`<= 32`, 0 pad bytes) | `XX` | X25519 | ChaChaPoly | SHA-256 |
| `Noise_IK_25519_ChaChaPoly_SHA256` | 32 | Zero-pad (`<= 32`, 0 pad bytes) | `IK` | X25519 | ChaChaPoly | SHA-256 |
| `Noise_XX_25519_ChaChaPoly_BLAKE2s` | 33 | Hash (`> 32`, `BLAKE2s(name)`) | `XX` | X25519 | ChaChaPoly | BLAKE2s |
| `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` | 37 | Hash (`> 32`, `BLAKE2s(name)`) | `IKpsk2` | X25519 | ChaChaPoly | BLAKE2s |

> Notice that `32` vs `33` bytes directly exercises the exact `<= HASHLEN` vs `> HASHLEN` boundary of §5.2.

---

## 3. Module Decomposition & Parallel Worker Ownership

### 3.1 Repository & Bazel Package Layout

```text
rattle-noise/
├── docs/                          # [spec]     DESIGN.md, SECURITY.md
├── toolchain/                     # [toolchain] Rattle/AnTT/x86-model setup & smoke test
├── interop/                       # [interop]  Rust snow peer, KAT vectors, vector-check
├── crypto/
│   ├── chacha20poly1305/          # [worker: aead]    RFC 8439 ChaCha20 + Poly1305 + AEAD
│   │   ├── BUILD.bazel
│   │   ├── lib.rtl                # Implementation + contracts
│   │   └── spec.antt              # Mathematical twin & RFC 8439 proofs
│   ├── sha256/                    # [worker: sha256]  FIPS 180-4 SHA-256
│   │   ├── BUILD.bazel
│   │   ├── lib.rtl
│   │   └── spec.antt
│   ├── blake2s/                   # [worker: blake2s] RFC 7693 BLAKE2s-256
│   │   ├── BUILD.bazel
│   │   ├── lib.rtl
│   │   └── spec.antt
│   └── x25519/                    # [worker: x25519]  RFC 7748 Curve25519 DH
│       ├── BUILD.bazel
│       ├── lib.rtl
│       └── spec.antt
└── core/
    ├── traits/                    # [worker: traits]  Cipher, Hash, Dh, NoiseError, HMAC, HKDF
    │   ├── BUILD.bazel
    │   ├── lib.rtl
    │   └── spec.antt
    ├── cipher_state/              # [worker: cipher]  Noise §5.1 CipherState
    │   ├── BUILD.bazel
    │   ├── lib.rtl
    │   └── spec.antt
    ├── symmetric_state/           # [worker: sym]     Noise §5.2 SymmetricState
    │   ├── BUILD.bazel
    │   ├── lib.rtl
    │   └── spec.antt
    └── handshake_state/           # [worker: hs]      Noise §5.3/§7/§9 HandshakeState, TransportState, suites
        ├── BUILD.bazel
        ├── lib.rtl
        ├── patterns.rtl           # NN, NK, XX, IK, IKpsk2 message pattern tables & typestates
        ├── transport.rtl          # TransportState (post-split initiator/responder wrappers)
        ├── suites.rtl             # Concrete 6 protocol-name instantiations
        └── spec.antt              # Handshake Agreement & Transport Round-Trip theorems
```

### 3.2 Dependency DAG & Parallelization Waves

```text
Wave 1 (100% parallel — 5 independent packages, zero shared files):
  ├── core/traits              (defines NoiseError, constants, Cipher/Hash/Dh traits, generic HMAC/HKDF)
  ├── crypto/chacha20poly1305  (pure primitive; implements core/traits::Cipher once Wave 1 joins or via adapter)
  ├── crypto/sha256            (pure primitive; implements core/traits::Hash)
  ├── crypto/blake2s           (pure primitive; implements core/traits::Hash)
  └── crypto/x25519            (pure primitive; implements core/traits::Dh)

Wave 2 (parallel after core/traits freezes):
  ├── core/cipher_state        (depends ONLY on core/traits)
  └── core/symmetric_state     (depends on core/traits + core/cipher_state interface)

Wave 3 (after Wave 2 + Wave 1 primitives):
  └── core/handshake_state     (depends on core/symmetric_state + concrete crypto/* for suite wiring)
```

> **Collision-free rule:** `core/cipher_state`, `core/symmetric_state`, and `core/handshake_state` are strictly generic over `C: Cipher`, `H: Hash`, and `D: Dh`. Consequently, all core proofs (CipherState, SymmetricState, HandshakeState, Handshake Agreement, Transport Round-Trip) can be developed and verified against the abstract `core/traits` contracts **in parallel** with the four `crypto/*` primitives.

---

## 4. Detailed Module Specifications & Formal Contracts

> **Notation note:** Contract blocks below use Rattle-style `#[total]`, `#[never_panics]`, `requires(...)`, and `ensures(...)` pseudocode. Exact surface syntax (e.g. slice indexing, generic trait bounds, or AnTT import directives) must follow the conventions verified by `toolchain/` from `anthropics/rattle`'s `AGENTS.md`/`SKILL.md`.

### 4.1 `core/traits`

#### Constants
- `MAX_MESSAGE_LEN: usize = 65535` (Noise §3)
- `KEYLEN: usize = 32`
- `TAGLEN: usize = 16`
- `MAX_NONCE: u64 = 0xFFFF_FFFF_FFFF_FFFF` (`2^64 - 1`, reserved for `REKEY`)
- `MAX_TRANSPORT_PLAINTEXT_LEN: usize = 65519` (`65535 - 16`)
- `PSK_LEN: usize = 32`

#### Error Type
```text
enum NoiseError {
    NonceExhausted,       // n == u64::MAX on encrypt/decrypt
    EmptyKey,             // rekey() called when k is empty
    AuthFailed,           // AEAD tag verification failed
    MessageTooLong,       // payload or message exceeds MAX_MESSAGE_LEN (65535)
    MessageTooShort,      // message shorter than required token + tag overhead
    BufferTooSmall,       // caller-supplied output slice cannot hold result
    InvalidDhOutput,      // X25519 shared secret is all-zeros (low-order point)
    InvalidPatternState,  // dynamic guard (unreachable under typestate API)
    MissingKey,           // required static key or PSK not configured for pattern
}
```

#### `Cipher` Trait (Noise §4.1)
- `encrypt(k: &[u8; 32], n: u64, ad: &[u8], plaintext: &[u8], out: &mut [u8]) -> Result<usize, NoiseError>`
  - `#[total]` (`#[never_panics]` + terminating)
  - `requires`: none (accepts arbitrary `ad`, `plaintext`, `out` lengths).
  - `ensures`:
    - If `plaintext.len() > MAX_TRANSPORT_PLAINTEXT_LEN`: returns `Err(NoiseError::MessageTooLong)`.
    - Else if `out.len() < plaintext.len() + TAGLEN`: returns `Err(NoiseError::BufferTooSmall)`.
    - Else: returns `Ok(plaintext.len() + TAGLEN)` and `out[..plaintext.len() + TAGLEN] == Spec.Cipher.encrypt(k, n, ad, plaintext)`.
- `decrypt(k: &[u8; 32], n: u64, ad: &[u8], ciphertext: &[u8], out: &mut [u8]) -> Result<usize, NoiseError>`
  - `#[total]`
  - `requires`: none.
  - `ensures`:
    - If `ciphertext.len() < TAGLEN`: returns `Err(NoiseError::MessageTooShort)`.
    - Else if `ciphertext.len() > MAX_MESSAGE_LEN`: returns `Err(NoiseError::MessageTooLong)`.
    - Else if `out.len() < ciphertext.len() - TAGLEN`: returns `Err(NoiseError::BufferTooSmall)`.
    - Else if `Spec.Cipher.decrypt(k, n, ad, ciphertext) == Some(pt)`: returns `Ok(pt.len())` and `out[..pt.len()] == pt`.
    - Else: returns `Err(NoiseError::AuthFailed)` (and `out` is zeroed over `0..ciphertext.len() - TAGLEN` so unauthenticated plaintext is never leaked).
- `rekey(k: &[u8; 32]) -> [u8; 32]`
  - `#[total]`
  - `ensures`: returns the first 32 bytes of `Spec.Cipher.encrypt(k, MAX_NONCE, &[], &[0u8; 32])`.
- **Algebraic Trait Law (discharged by every `Cipher` implementation):**
  - **AEAD Round-Trip:** For all `k: [u8; 32]`, `n: u64`, `ad`, `pt` with `pt.len() <= MAX_TRANSPORT_PLAINTEXT_LEN`:
    `Spec.Cipher.decrypt(k, n, ad, Spec.Cipher.encrypt(k, n, ad, pt)) == Some(pt)`.

#### `Hash` Trait (Noise §4.1, §4.3)
- Associated constants: `HASHLEN: usize = 32`, `BLOCKLEN: usize = 64` (for SHA-256 and BLAKE2s; if SHA-512/BLAKE2b are ever added later, `HASHLEN = 64`, `BLOCKLEN = 128`).
- `hash(data: &[u8]) -> [u8; 32]` — `#[total]`, matches `Spec.Hash.hash(data)`.
- `hash_two(a: &[u8], b: &[u8]) -> [u8; 32]` — `#[total]`, avoids allocating `a || b`; `ensures`: result `== Spec.Hash.hash(a ++ b)`.
- **Generic `hmac_hash<H: Hash>(key: &[u8], data: &[u8]) -> [u8; 32]`** (RFC 2104, Noise §4.3):
  - `#[total]`
  - If `key.len() > H::BLOCKLEN`, `k0 = H::hash(key)` zero-padded to `BLOCKLEN`; else `k0 = key` zero-padded to `BLOCKLEN`.
  - `inner = H::hash_two(k0 ^ 0x36, data)`; returns `H::hash_two(k0 ^ 0x5c, &inner)`.
- **Generic `hkdf2<H: Hash>(chaining_key: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32])`** (Noise §4.3):
  - `temp_key = hmac_hash(chaining_key, ikm)`
  - `output1 = hmac_hash(&temp_key, &[0x01])`
  - `output2 = hmac_hash(&temp_key, &(output1 || [0x02]))`
- **Generic `hkdf3<H: Hash>(chaining_key: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32])`** (Noise §4.3, used for PSK `MixKeyAndHash`):
  - `output1, output2` as above;
  - `output3 = hmac_hash(&temp_key, &(output2 || [0x03]))`.

#### `Dh` Trait (Noise §4.1)
- Associated constant: `DHLEN: usize = 32`.
- `derive_public(private: &[u8; 32]) -> [u8; 32]` — `#[total]`, computes `DH(private, BASEPOINT)`.
- `dh(private: &[u8; 32], public: &[u8; 32]) -> Result<[u8; 32], NoiseError>` — `#[total]`.
  - `ensures`:
    - If `Spec.Dh.dh(private, public) == [0u8; 32]`: returns `Err(NoiseError::InvalidDhOutput)`.
    - Else: returns `Ok(out)` with `out == Spec.Dh.dh(private, public) && out != [0u8; 32]`.
- **Algebraic Trait Law (discharged by `crypto/x25519`):**
  - **DH Commutativity:** For all `a, b: [u8; 32]`:
    `Spec.Dh.dh(a, Spec.Dh.derive_public(b)) == Spec.Dh.dh(b, Spec.Dh.derive_public(a))`.

---

### 4.2 `crypto/chacha20poly1305` (RFC 8439 + Noise §12.2)

- **ChaCha20 (`chacha20_block`, `chacha20_xor`):**
  - Constants `"expand 32-byte k"` (`0x61707865, 0x3320646e, 0x79622d32, 0x6b206574`).
  - 20 rounds = 10 double-rounds (4 column quarter-rounds + 4 diagonal quarter-rounds).
  - Noise 96-bit nonce layout (§12.2): `nonce12 = [0, 0, 0, 0] || n.to_le_bytes()`.
  - `otk = chacha20_block(k, counter = 0, nonce12)[0..32]`.
  - Keystream encryption starts at `counter = 1`.
  - Because `MAX_TRANSPORT_PLAINTEXT_LEN = 65519` requires at most `ceil(65519 / 64) = 1024` blocks, `counter` stays strictly in `1..=1024 < u32::MAX`, so 32-bit block counter overflow is mathematically impossible.
- **Poly1305 (`poly1305_mac`):**
  - Clamp `r = otk[0..16]` with mask `0x0ffffffc_0ffffffc_0ffffffc_0fffffff`, `s = otk[16..32]`.
  - Modular arithmetic over prime $p = 2^{130} - 5$ using 5×26-bit (or 3×44-bit) radix limbs with explicit carry propagation and final conditional subtraction so the result is canonical in $[0, 2^{128})$.
  - AEAD MAC input framing (RFC 8439 §2.8): `ad || pad16(ad) || ct || pad16(ct) || (ad.len() as u64).to_le_bytes() || (ct.len() as u64).to_le_bytes()`.
  - Constant-time 16-byte tag equality (`fold_or(tag[i] ^ expected[i]) == 0`).
- **Verification obligations:** `#[total]`, overflow-free limb arithmetic, canonical reduction mod $2^{130}-5$, AEAD round-trip theorem (`decrypt(encrypt(pt)) == Ok(pt)`), and RFC 8439 §2.8.2 KAT equivalence.

---

### 4.3 `crypto/sha256` (FIPS 180-4)

- Standard SHA-256 initial hash values $H_0^{(0)} \dots H_7^{(0)}$ and 64 round constants $K_0 \dots K_{63}$.
- Streaming `Sha256Hasher` (`new`, `update`, `finalize`) supporting `hash_two` without intermediate heap allocation.
- Bit-length counter tracked in `u64` (or `u128` to prevent overflow for inputs near $2^{61}$ bytes; for Noise slices `<= 65535`, bit length is `<= 524280`).
- `#[total]`, zero panics on arbitrary-length slices, functional equivalence to AnTT FIPS 180-4 mathematical twin.

---

### 4.4 `crypto/blake2s` (RFC 7693)

- Unkeyed BLAKE2s-256 (`outlen = 32`, `keylen = 0`, `fanout = 1`, `depth = 1`).
- Parameter block word 0 XORed into `IV[0]`: `h[0] = IV[0] ^ 0x0101_0020`.
- 10 rounds using RFC 7693 `SIGMA` permutation table and `G` mixing function (rotations `16, 12, 8, 7`).
- Critical RFC 7693 edge case: **empty message (`len == 0`)** still executes exactly one final compression block with `t = 0`, `f0 = 0xFFFF_FFFF`, and 64 zero bytes! (Common implementation bug; must be explicitly proved against the AnTT twin and checked against RFC 7693 empty-input KAT.)
- Streaming `Blake2sHasher` (`new`, `update`, `finalize`) supporting `hash_two` cleanly, holding back the final full block until `finalize` so `last_block = true` is set on the exact final block even when total length is a non-zero multiple of 64.
- `#[total]`, functional equivalence to AnTT RFC 7693 twin.

---

### 4.5 `crypto/x25519` (RFC 7748)

- Field arithmetic over $\mathbb{F}_p$ where $p = 2^{255} - 19$, using 5×51-bit limbs (`[u64; 5]`, with intermediate products in `u128`) or 10×25.5-bit limbs; all limb bounds statically proved to never overflow `u64`/`u128`.
- Canonical reduction to $[0, p)$ at serialization (`to_bytes`) via branchless conditional subtraction of $p$.
- Input clamping per RFC 7748 §5:
  - Scalar: `k[0] &= 248; k[31] &= 127; k[31] |= 64;`
  - u-coordinate: `u[31] &= 127;` (mask off most significant bit, accept non-canonical $u \in [p, 2^{255})$ per RFC 7748 §5).
- Constant-time 255-step Montgomery ladder (`a24 = 121665`), constant-time `cswap`, and Fermat inversion $z^{p-2} \bmod p$ via fixed addition chain.
- Basepoint `G = [9, 0, ..., 0]`.
- All-zero output check: `ct_is_zero(&out)` -> `Err(NoiseError::InvalidDhOutput)` per Noise §12.1.
- **Key algebraic theorem:** Prove `Spec.X25519.dh(a, Spec.X25519.derive_public(b)) == Spec.X25519.dh(b, Spec.X25519.derive_public(a))` in AnTT (via Montgomery ladder scalar multiplication correspondence $[k](P)$ on Curve25519, where $[a]([b]G) = [a \cdot b]G = [b \cdot a]G = [b]([a]G)$).

---

### 4.6 `core/cipher_state` (Noise §5.1)

```text
struct CipherState<C: Cipher> {
    k: Option<[u8; 32]>,
    n: u64,
}
```

| Method | Exact Noise §5.1 Semantics | Formal Contract / Edge Cases |
| --- | --- | --- |
| `initialize_key(key: Option<[u8; 32]>) -> Self` | `k = key; n = 0` | `ensures`: `self.k == key && self.n == 0` |
| `has_key(&self) -> bool` | `k.is_some()` | `ensures`: `result == self.k.is_some()` |
| `set_nonce(&mut self, nonce: u64)` | `n = nonce` (for testing/spec completeness; restricted visibility in public API) | `ensures`: `self.n == nonce && self.k == old(self.k)` |
| `encrypt_with_ad(&mut self, ad: &[u8], pt: &[u8], out: &mut [u8]) -> Result<usize, NoiseError>` | If `k == None`: copy `pt` to `out`, return `Ok(pt.len())` without modifying `n`. If `k == Some(key)`: if `n == u64::MAX` return `Err(NonceExhausted)`; else `C::encrypt(key, n, ad, pt, out)?; n += 1`. | **Atomic on error:** any `Err` leaves `self == old(self)`. On `Ok` with `has_key`, `self.n == old(self.n) + 1`. |
| `decrypt_with_ad(&mut self, ad: &[u8], ct: &[u8], out: &mut [u8]) -> Result<usize, NoiseError>` | If `k == None`: copy `ct` to `out`, return `Ok(ct.len())` without modifying `n`. If `k == Some(key)`: if `n == u64::MAX` return `Err(NonceExhausted)`; else `C::decrypt(key, n, ad, ct, out)?; n += 1`. | **Atomic on error:** if `AuthFailed` or `NonceExhausted` or length error, `self == old(self)` (`n` NOT incremented). On `Ok` with `has_key`, `self.n == old(self.n) + 1`. |
| `rekey(&mut self) -> Result<(), NoiseError>` | If `k == None`: `Err(EmptyKey)`. Else `k = Some(C::rekey(key))`. **`n` is NOT reset.** | `ensures`: `self.n == old(self.n)`. |

---

### 4.7 `core/symmetric_state` (Noise §5.2)

```text
struct SymmetricState<C: Cipher, H: Hash> {
    cipher_state: CipherState<C>,
    ck: [u8; 32],
    h: [u8; 32],
}
```

| Method | Exact Noise §5.2 Semantics | Formal Contract / Edge Cases |
| --- | --- | --- |
| `initialize_symmetric(protocol_name: &[u8]) -> Self` | If `protocol_name.len() <= 32`: `h = protocol_name \|\| zeros(32 - len)`. Else: `h = H::hash(protocol_name)`. `ck = h`, `cipher_state = initialize_key(None)`. | Handles `len == 0`, `len == 32`, `len == 33`, `len > 65535` without panic. |
| `mix_key(&mut self, ikm: &[u8])` | `(ck', temp_k) = hkdf2::<H>(&self.ck, ikm); self.ck = ck'; self.cipher_state.initialize_key(Some(temp_k))`. | Resets `cipher_state.n = 0`, sets `has_key() == true`. |
| `mix_hash(&mut self, data: &[u8])` | `self.h = H::hash_two(&self.h, data)`. | `ck` and `cipher_state` unchanged. |
| `mix_key_and_hash(&mut self, ikm: &[u8])` | `(ck', temp_h, temp_k) = hkdf3::<H>(&self.ck, ikm); self.ck = ck'; self.mix_hash(&temp_h); self.cipher_state.initialize_key(Some(temp_k))`. | Exact 3-output HKDF for PSK (§5.2, §9). |
| `get_handshake_hash(&self) -> [u8; 32]` | Returns `self.h`. | Pure accessor. |
| `encrypt_and_hash(&mut self, pt: &[u8], out: &mut [u8]) -> Result<usize, NoiseError>` | `len = self.cipher_state.encrypt_with_ad(&self.h, pt, out)?; self.mix_hash(&out[..len]); Ok(len)`. | **Atomic on error:** `self == old(self)`. |
| `decrypt_and_hash(&mut self, ct: &[u8], out: &mut [u8]) -> Result<usize, NoiseError>` | `len = self.cipher_state.decrypt_with_ad(&self.h, ct, out)?; self.mix_hash(ct); Ok(len)`. | **Atomic on error (§5.2):** if `decrypt_with_ad` fails, `h` is NOT mixed and `n` is NOT incremented (`self == old(self)`). |
| `split(self) -> (CipherState<C>, CipherState<C>, [u8; 32])` | `(k1, k2) = hkdf2::<H>(&self.ck, &[]); (initialize_key(Some(k1)), initialize_key(Some(k2)), self.h)`. | **Consumes `self` by value** (linear non-reuse). Both returned `CipherState`s have `has_key() == true && n == 0`. |

---

### 4.8 `core/handshake_state` (Noise §5.3, §7, §9) & `TransportState`

#### Supported Handshake Patterns & Token Schedules

| Pattern | Pre-messages | Message 1 (`->`) | Message 2 (`<-`) | Message 3 (`->`) | PSK Mode? |
| --- | --- | --- | --- | --- | --- |
| `NN` | *(none)* | `e` | `e, ee` | *(done)* | No |
| `NK` | `<- s` | `e, es` | `e, ee` | *(done)* | No |
| `XX` | *(none)* | `e` | `e, ee, s, es` | `s, se` | No |
| `IK` | `<- s` | `e, es, s, ss` | `e, ee, se` | *(done)* | No |
| `IKpsk2` | `<- s` | `e, es, s, ss` | `e, ee, se, psk` | *(done)* | **Yes** (`psk` at end of msg 2) |

#### Initialization Sequence (§5.3)
1. `symmetric_state = SymmetricState::initialize_symmetric(protocol_name)`
2. `symmetric_state.mix_hash(prologue)` *(unconditional, even if `prologue` is empty!)*
3. Mix pre-message public keys in spec order:
   - Initiator pre-messages (`->`): none for `{NN, NK, XX, IK, IKpsk2}`.
   - Responder pre-messages (`<-`): for `NK`, `IK`, `IKpsk2`, `symmetric_state.mix_hash(&rs_pub)` (for initiator) or `symmetric_state.mix_hash(&s_pub)` (for responder).
4. Validate required keys are present (`s` for responder in `NK/XX/IK/IKpsk2`; `s` for initiator in `XX/IK/IKpsk2`; `rs` for initiator in `NK/IK/IKpsk2`; `psk` for both in `IKpsk2`).

#### Token Processing Rules (§5.3 & §9.2)
For `write_message(payload, ephemeral_priv, out)` and `read_message(message, out)`:
- **Atomic staging:** Execute all mutations on a local copy `let mut next = self.clone();`. Only assign `self = next;` on `Ok(...)`. Any error at any token or payload decryption leaves `self` bit-for-bit unchanged.
- **Length enforcement:**
  - `write_message`: compute exact overhead (sum of `32` per `e`, `32` or `48` per `s` depending on `has_key()`, plus `16` for payload if `has_key()` after tokens) and verify `overhead + payload.len() <= MAX_MESSAGE_LEN (65535)` and `out.len() >= overhead + payload.len()` before writing.
  - `read_message`: verify `message.len() <= MAX_MESSAGE_LEN (65535)` immediately.
- **Token `e`:**
  - Write: `e = (ephemeral_priv, D::derive_public(ephemeral_priv))`; append `e.pub` (32 bytes); `next.ss.mix_hash(&e.pub)`; **if PSK mode (`IKpsk2`), immediately call `next.ss.mix_key(&e.pub)` (§9.2)!**
  - Read: take 32 bytes as `re`; `next.ss.mix_hash(&re)`; **if PSK mode (`IKpsk2`), immediately call `next.ss.mix_key(&re)` (§9.2)!**
- **Token `s`:**
  - Write: `encrypt_and_hash(&s.pub, ...)` (writes 32 bytes if `!has_key()`, 48 bytes if `has_key()`).
  - Read: take `if has_key() { 48 } else { 32 }` bytes; `decrypt_and_hash(..., &mut rs)`.
- **Tokens `ee`, `es`, `se`, `ss`:**
  - `ee`: `mix_key(&D::dh(e.priv, re)?)`
  - `es`: Initiator uses `dh(e.priv, rs)`; Responder uses `dh(s.priv, re)`.
  - `se`: Initiator uses `dh(s.priv, re)`; Responder uses `dh(e.priv, rs)`.
  - `ss`: `mix_key(&D::dh(s.priv, rs)?)`
- **Token `psk` (§9.2):**
  - `next.ss.mix_key_and_hash(&psk)` (3-output HKDF).
- **Final Payload:**
  - Write: `encrypt_and_hash(payload, ...)`
  - Read: `decrypt_and_hash(remaining_bytes, out)`

#### Typestate / Turn-Order & Post-Split Non-Reuse
Use zero-cost phantom/indexed state types (or distinct step structs) to enforce turn order and non-reuse at compile time:
- `HandshakeWrite<P, R, Step>`: exposes **only** `write_message(self, payload, eph_opt, out) -> Result<(NextState, usize), (Self, NoiseError)>`.
  - Returning `(Self, NoiseError)` on failure preserves both linear ownership and atomic rollback!
- `HandshakeRead<P, R, Step>`: exposes **only** `read_message(self, msg, out) -> Result<(NextState, usize), (Self, NoiseError)>`.
- `HandshakeDone<C, H, R>`: exposes **only** `into_transport(self) -> TransportState<C>` (consuming `self` by value, making post-split handshake reuse a compile-time error).
- `TransportState<C>`:
  - Holds `tx: CipherState<C>`, `rx: CipherState<C>`, `handshake_hash: [u8; 32]`.
  - Initiator sets `(tx, rx) = (c1, c2)`; Responder sets `(tx, rx) = (c2, c1)`.
  - Invariant: `tx.has_key() && rx.has_key()`.
  - `write_message(&mut self, pt: &[u8], out: &mut [u8]) -> Result<usize, NoiseError>`: calls `self.tx.encrypt_with_ad(&[], pt, out)` (enforcing `pt.len() <= 65519` and `tx.n < u64::MAX`).
  - `read_message(&mut self, ct: &[u8], out: &mut [u8]) -> Result<usize, NoiseError>`: calls `self.rx.decrypt_with_ad(&[], ct, out)` (enforcing `16 <= ct.len() <= 65535` and `rx.n < u64::MAX`).
  - `rekey_tx(&mut self)` / `rekey_rx(&mut self)`: calls `tx.rekey()` / `rx.rekey()`.

---

## 5. Exact Noise Rev. 34 Edge-Case Checklist

Every implementation and AnTT proof MUST explicitly handle and test these 8 edge cases:

1. **Empty `k` (§5.1):** `EncryptWithAd` and `DecryptWithAd` are pass-throughs returning plaintext/ciphertext unchanged and **never** incrementing `n` or checking `n == u64::MAX`. `Rekey` returns `Err(NoiseError::EmptyKey)`.
2. **`MAX_MESSAGE_LEN = 65535` (§3, §5.3, §7):** Wire messages `> 65535` bytes are rejected with `Err(NoiseError::MessageTooLong)`. Transport plaintexts `> 65519` bytes are rejected. Zero-length plaintexts (`0` bytes -> `16`-byte tag) are valid. Arbitrary caller buffers (`0..=65535+`) never panic.
3. **`n == u64::MAX` (`2^64 - 1`) (§5.1):** `encrypt_with_ad` and `decrypt_with_ad` fail with `Err(NoiseError::NonceExhausted)` without wrapping `n` to `0` and without calling AEAD. `rekey` uses nonce `2^64 - 1` internally and **does not reset `n`**.
4. **Atomic Rollback on `decrypt_and_hash` & `read_message` Failure (§5.2, §5.3):** If AEAD authentication (or length/DH validation) fails at any point, `n`, `k`, `ck`, `h`, `re`, `rs`, and the handshake step remain bit-for-bit identical to the pre-call state.
5. **HKDF 2-Output vs 3-Output (§4.3, §5.2, §9):** `MixKey` and `Split` use `HKDF(..., 2)`; `MixKeyAndHash` (for `psk`) uses `HKDF(..., 3)` with `output2` mixed into `h` and `output3` installed as `k`.
6. **PSK `e`-Token Rule (§9.2):** In `IKpsk2`, processing `e` (both write and read) calls `MixHash(e)` **and** `MixKey(e)`. Omitting `MixKey(e)` is a classic spec bug that breaks `IKpsk2` interop.
7. **Prologue Mixing (§5.3):** `MixHash(prologue)` is always executed immediately after `InitializeSymmetric(protocol_name)`, even when `prologue` is empty (`&[]`).
8. **`protocol_name` Length Boundary (§5.2):** `len <= 32` is right-padded with `0x00` bytes to 32 bytes (`Noise_XX_25519_ChaChaPoly_SHA256` is 32 bytes -> 0 pad bytes); `len > 32` is hashed with `H::hash(protocol_name)` (`Noise_XX_25519_ChaChaPoly_BLAKE2s` is 33 bytes -> hashed; `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` is 37 bytes -> hashed).

---

## 6. Gate 2 Formal Verification Obligations (AnTT Theorems)

All 7 obligations below must be discharged in AnTT with zero `proved = False` and carried through `x86-model` verification.

### VO-1: `#[never_panics]`, `#[total]`, and Arbitrary-Input Bounds Safety
- **Scope:** Every public and private function across `crypto/*` and `core/*`.
- **Requirement:** Every function carries `#[total]` (which implies `#[never_panics]` + termination). All slice accesses, arithmetic, and length calculations are proved in-bounds and overflow-free for all inputs `len ∈ [0, usize::MAX]` (specifically including `0`, `1..65535`, `65535`, `65536`, and `usize::MAX`).
- **Verification reach:** Discharged by Rattle contract checker + AnTT + `x86-model` (proving the emitted x86-64 instructions never trap/abort on any valid calling-convention input).

### VO-2: Typestate Turn-Order & Post-Split Non-Reuse
- **Compile-time guarantee:** Linear/typestate types `HandshakeWrite<P, R, S>`, `HandshakeRead<P, R, S>`, and `HandshakeDone<C, H, R>` ensure:
  - Only the valid action (`write_message` or `read_message`) exists for each `(Pattern, Role, Step)`.
  - `into_transport(self)` consumes `HandshakeDone` by move, making post-split handshake reuse unrepresentable.
- **AnTT Theorem (`handshake_turn_order_sound`):**
  ```text
  theorem handshake_turn_order_sound (P : Pattern) (R : Role) (s : Step P) :
    ValidStep P R s →
    (CanWrite P R s ↔ ¬CanRead P R s ∧ ¬IsDone P s) ∧
    (IsDone P s → NextStep P s = None)
  ```

### VO-3: Nonce Monotonicity & `n == 2^64 - 1` Rejection
- **AnTT Theorems:**
  ```text
  theorem cipher_state_nonce_monotonic
    (cs cs' : CipherState C) (ad pt : Bytes) (ct : Bytes) :
    has_key cs = true →
    cs.n < MAX_NONCE →
    encrypt_with_ad cs ad pt = Ok (cs', ct) →
    cs'.n = cs.n + 1 ∧ cs'.k = cs.k

  theorem cipher_state_nonce_exhausted_rejected
    (cs : CipherState C) (ad msg : Bytes) :
    has_key cs = true →
    cs.n = MAX_NONCE →
    encrypt_with_ad cs ad msg = Err NonceExhausted ∧
    decrypt_with_ad cs ad msg = Err NonceExhausted

  theorem cipher_state_rekey_preserves_nonce
    (cs cs' : CipherState C) :
    rekey cs = Ok cs' →
    cs'.n = cs.n ∧ has_key cs' = true
  ```
- **Corollary (Unique Nonce Sequence):** Any sequence of `m` successful `encrypt_with_ad` calls without `mix_key`/`initialize_key` uses strictly increasing nonces $n_0 < n_1 < \dots < n_{m-1} < 2^{64} - 1$; no `(k, n)` pair is ever reused.

### VO-4: Atomic State Preservation on AEAD Auth Failure (and Any Error)
- **AnTT Theorems:**
  ```text
  theorem cipher_state_decrypt_atomic
    (cs : CipherState C) (ad ct : Bytes) (e : NoiseError) :
    decrypt_with_ad cs ad ct = Err (cs', e) → cs' ≡ cs

  theorem symmetric_state_decrypt_and_hash_atomic
    (ss : SymmetricState C H) (ct : Bytes) (e : NoiseError) :
    decrypt_and_hash ss ct = Err (ss', e) → ss' ≡ ss

  theorem handshake_read_message_atomic
    (hs : HandshakeRead P R Step) (msg : Bytes) (e : NoiseError) :
    read_message hs msg = Err (hs', e) → hs' ≡ hs
  ```

### VO-5: AnTT Mathematical Twin Equivalence
- Pure functional AnTT reference models `Spec.CipherState`, `Spec.SymmetricState`, `Spec.HandshakeState` (plus `Spec.ChaCha20Poly1305`, `Spec.SHA256`, `Spec.BLAKE2s`, `Spec.X25519`) transcribed directly from Noise Rev. 34 and the RFCs.
- Abstraction maps `α_cs`, `α_ss`, `α_hs` from Rattle representations to AnTT spec states.
- **Simulation Theorems:** For every operation `op` in `CipherState`, `SymmetricState`, and `HandshakeState`:
  ```text
  theorem op_refines_spec (s : ImplState) (args : Args) :
    map_result α (impl_op s args) ≡ spec_op (α s) args
  ```

### VO-6: Handshake Agreement Theorem
- **AnTT Theorem (`handshake_agreement`):**
  For every pattern `P ∈ {NN, NK, XX, IK, IKpsk2}`, cipher suite `(D, C, H)` satisfying the `Dh` commutativity law and `Cipher` AEAD round-trip law, any `prologue`, valid key material `(s_I, e_I, s_R, e_R, psk)` (where all DH exchanges produce non-zero outputs), and valid payloads `(pt_1, pt_2[, pt_3])` within `MAX_MESSAGE_LEN`:
  ```text
  theorem handshake_agreement :
    run_handshake_pair P prologue keys payloads
      = Ok ((c1_I, c2_I, h_I), (c1_R, c2_R, h_R), delivered_payloads) →
    c1_I ≡ c1_R ∧ c2_I ≡ c2_R ∧ h_I ≡ h_R ∧
    delivered_payloads ≡ payloads
  ```
- **Proof strategy:** Prove once generically over `D: Dh`, `C: Cipher`, `H: Hash` using:
  1. `Spec.Dh` commutativity (`DH(a, pub(b)) ≡ DH(b, pub(a))`),
  2. `Spec.Cipher` round-trip (`decrypt(k, n, ad, encrypt(k, n, ad, pt)) ≡ Some pt`),
  3. Step-by-step induction showing `ss_I ≡ ss_R` after every message exchange (both sides execute identical `mix_hash`, `mix_key`, and `mix_key_and_hash` calls in identical order with identical inputs),
  4. Determinism of `split` giving `(c1_I, c2_I, h_I) ≡ (c1_R, c2_R, h_R)`.
  Then instantiate for all 6 concrete suites.

### VO-7: Transport Round-Trip Theorem
- **AnTT Theorem (`transport_round_trip`):**
  For any `tx, rx : CipherState C` with `tx ≡ rx`, `has_key tx = true`, `tx.n < MAX_NONCE`, and any `pt : Bytes` with `len pt <= MAX_TRANSPORT_PLAINTEXT_LEN`:
  ```text
  theorem transport_round_trip :
    ∃ (tx' rx' : CipherState C) (ct : Bytes),
      encrypt_with_ad tx [] pt = Ok (tx', ct) ∧
      decrypt_with_ad rx [] ct = Ok (rx', pt) ∧
      tx' ≡ rx' ∧
      tx'.n = tx.n + 1
  ```
- **Corollary:** Lifting to `TransportState<C>` obtained from `handshake_agreement` proves that both Initiator→Responder (`c1`) and Responder→Initiator (`c2`) transport channels preserve exact plaintext round-trip for up to $2^{64} - 1$ messages per direction.

---

## 7. Verification & Interop Validation Pipeline

1. **Formal Gate (per package & workspace-wide):**
   - Build and verify every `rattle_library` target with AnTT + `x86-model` (zero `proved = False`).
2. **Empirical Ground-Truth Gate (`interop/`):**
   - Run all stored KAT vectors (RFC 8439, FIPS 180-4, RFC 7693, RFC 7748, and official Noise Rev. 34 handshake vectors for all 6 suites) against the compiled `rattle-noise` binary via `vector-check`.
   - Run live localhost TCP interop between `rattle-noise` and Rust `snow-peer` (both as initiator and as responder) for `Noise_XX_25519_ChaChaPoly_SHA256`, `Noise_XX_25519_ChaChaPoly_BLAKE2s`, and `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`.
