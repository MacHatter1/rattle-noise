# `rattle-noise` Interoperability & Test-Vector Suite

Empirical ground-truth test vectors, reference verifier (`vector-check`), and TCP interoperability peer (`snow-peer`) built with Rust [`snow`](https://crates.io/crates/snow) (Noise Protocol Framework Revision 34).

## Stored Test Vectors (`vectors/`)

| File | Standard / Source | Coverage |
| --- | --- | --- |
| `vectors/noise_rev34.json` | Official Noise Rev. 34 (`cacophony.txt`) | 12 handshake + transport vectors (`NN`, `NK`, `XX`, `IK`, `IKpsk2`, `XXpsk3` × `25519_ChaChaPoly_{SHA256,BLAKE2s}`), each with `handshake_hash` and 6 messages |
| `vectors/rfc8439_chachapoly.json` | RFC 8439 §2.8.2, App. A.5 + Noise boundaries | 5 AEAD encrypt/decrypt/tamper vectors (incl. empty PT/AAD and max-nonce rekey) |
| `vectors/fips180_4_sha256.json` | FIPS 180-4 / NIST CAVP + Noise names | 7 SHA-256 vectors (empty, `"abc"`, 55/56/64/112-byte boundaries, long protocol name) |
| `vectors/rfc7693_blake2s.json` | RFC 7693 Appendix B + Noise names | 7 BLAKE2s-256 vectors (empty, `"abc"`, 63/64/65-byte boundaries, long protocol names) |
| `vectors/rfc7748_x25519.json` | RFC 7748 §5.2 & §6.1 | 7 X25519 vectors (scalar mult, Alice/Bob DH exchange, low-order zero point) |

## Quick Start

```bash
# Run all primitive KATs, Noise Rev. 34 vectors, CLI protocol checks, and snow-to-snow TCP interop tests
cargo test

# Verify built-in snow against 100% of stored vectors
cargo run --bin vector-check

# Verify an external binary (e.g. rattle-noise) against the exact same vectors
cargo run --bin vector-check -- --external /path/to/rattle-noise-vector-runner
```

## TCP Interop Peer (`snow-peer`)

Wire framing: **2-byte big-endian unsigned length prefix** (`u16::to_be_bytes`) followed by the raw Noise message bytes (up to 65,535 bytes), matching Noise Spec §13.

Supported patterns include `Noise_XX_25519_ChaChaPoly_SHA256`, `Noise_XX_25519_ChaChaPoly_BLAKE2s`, and `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` (and any other valid `snow` Noise Rev. 34 pattern).

```bash
# Terminal 1: Responder (XX + SHA256, echoing transport payloads)
cargo run --bin snow-peer -- \
  --role responder \
  --addr 127.0.0.1:4242 \
  --protocol Noise_XX_25519_ChaChaPoly_SHA256 \
  --echo

# Terminal 2: Initiator
cargo run --bin snow-peer -- \
  --role initiator \
  --addr 127.0.0.1:4242 \
  --protocol Noise_XX_25519_ChaChaPoly_SHA256 \
  --message "hello" --message "world" \
  --expect "hello" --expect "world"
```

For `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, pass `--local-static <hex32>`, `--psk <hex32>`, and (on the initiator) `--remote-static <hex32>` (the responder's X25519 public key).

On completion, `snow-peer` prints a JSON session summary to `stdout` containing `handshake_hash`, `remote_static`, `received_handshake_payloads`, `received_transport_payloads`, and `sent_transport_payloads`.

## External Stdin/Stdout Hex Protocol (`vector-check --external`)

To let our pure-Rattle `rattle-noise` binary run the exact same vector suite without implementing a JSON parser, `vector-check --external <cmd> [--external-arg <arg> ...]` speaks a line-oriented, space-delimited lowercase-hex protocol over stdin/stdout.

Empty byte strings and absent optional fields are encoded as `-`.

### Commands & Responses

1. **SHA-256**
   - Request:  `SHA256 <hex_input_or_->`
   - Response: `OK <64_hex_chars>`
2. **BLAKE2s-256**
   - Request:  `BLAKE2S <hex_input_or_->`
   - Response: `OK <64_hex_chars>`
3. **X25519**
   - Request:  `X25519 <scalar_hex32> <u_coord_hex32>`
   - Response: `OK <shared_secret_hex32>`
4. **ChaCha20-Poly1305 Encrypt**
   - Request:  `CHACHAPOLY_ENCRYPT <key_hex32> <nonce_hex12> <aad_hex_or_-> <pt_hex_or_->`
   - Response: `OK <ciphertext_plus_16byte_tag_hex>`
5. **ChaCha20-Poly1305 Decrypt**
   - Request:  `CHACHAPOLY_DECRYPT <key_hex32> <nonce_hex12> <aad_hex_or_-> <ct_plus_tag_hex>`
   - Response: `OK <pt_hex_or_->` (or `ERR <reason>` on authentication failure)
6. **Noise Rev. 34 Handshake + Transport Vector**
   - Request:
     `NOISE_VECTOR <protocol_name> <init_prologue> <resp_prologue> <init_s> <init_e> <init_rs> <resp_s> <resp_e> <resp_rs> <init_psks_csv> <resp_psks_csv> <payload_0> ... <payload_k>`
     - Any absent/empty field is `-`. Multiple PSKs (if any) are comma-separated hex strings.
     - The runner initializes both initiator and responder with the specified keys/prologues/PSKs, executes all handshake messages (alternating initiator/responder starting with initiator), captures `handshake_hash`, splits into transport mode, and executes all remaining transport messages (verifying decrypted payloads on the receiving side at every step).
   - Response:
     `OK <handshake_hash_hex> <ct_0_hex> ... <ct_k_hex>`
7. **Shutdown**
   - Request:  `QUIT`
   - Behavior: Process exits cleanly with status 0.
