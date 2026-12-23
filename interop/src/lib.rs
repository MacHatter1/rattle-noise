pub mod rattle_rt;

use blake2::{Blake2s256, Digest};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use snow::{
    params::{HandshakeModifier, NoiseParams},
    Builder, HandshakeState,
};
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    path::Path,
    process::{Command, Stdio},
};
use x25519_dalek::x25519;

// ---------------------------------------------------------------------------
// Vector data models
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoiseMessage {
    pub payload: String,
    pub ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoiseVector {
    #[serde(default)]
    pub name: Option<String>,
    pub protocol_name: String,
    #[serde(default)]
    pub fail: Option<bool>,
    #[serde(default)]
    pub fallback: Option<bool>,
    #[serde(default)]
    pub init_prologue: String,
    #[serde(default)]
    pub init_psks: Option<Vec<String>>,
    #[serde(default)]
    pub init_static: Option<String>,
    #[serde(default)]
    pub init_ephemeral: Option<String>,
    #[serde(default)]
    pub init_remote_static: Option<String>,
    #[serde(default)]
    pub resp_prologue: String,
    #[serde(default)]
    pub resp_psks: Option<Vec<String>>,
    #[serde(default)]
    pub resp_static: Option<String>,
    #[serde(default)]
    pub resp_ephemeral: Option<String>,
    #[serde(default)]
    pub resp_remote_static: Option<String>,
    #[serde(default)]
    pub handshake_hash: Option<String>,
    pub messages: Vec<NoiseMessage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoiseVectorFile {
    pub source: String,
    pub revision: u32,
    pub vectors: Vec<NoiseVector>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChaChaPolyVector {
    pub name: String,
    pub key: String,
    pub nonce: String,
    pub aad: String,
    pub plaintext: String,
    pub ciphertext: String,
    pub tag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChaChaPolyVectorFile {
    pub source: String,
    pub algorithm: String,
    pub vectors: Vec<ChaChaPolyVector>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashVector {
    pub name: String,
    pub input: String,
    pub digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashVectorFile {
    pub source: String,
    pub algorithm: String,
    pub vectors: Vec<HashVector>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct X25519Vector {
    pub name: String,
    pub scalar: String,
    pub u_coordinate: String,
    pub shared_secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct X25519VectorFile {
    pub source: String,
    pub algorithm: String,
    pub vectors: Vec<X25519Vector>,
}

#[derive(Debug, Clone)]
pub struct VectorSuite {
    pub noise: NoiseVectorFile,
    pub chachapoly: ChaChaPolyVectorFile,
    pub sha256: HashVectorFile,
    pub blake2s: HashVectorFile,
    pub x25519: X25519VectorFile,
}

impl VectorSuite {
    pub fn load_from_dir(dir: &Path) -> Result<Self, String> {
        let load = |file: &str| -> Result<String, String> {
            let path = dir.join(file);
            fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {}", path.display(), e))
        };

        let noise: NoiseVectorFile = serde_json::from_str(&load("noise_rev34.json")?)
            .map_err(|e| format!("parse noise_rev34.json: {}", e))?;
        let chachapoly: ChaChaPolyVectorFile =
            serde_json::from_str(&load("rfc8439_chachapoly.json")?)
                .map_err(|e| format!("parse rfc8439_chachapoly.json: {}", e))?;
        let sha256: HashVectorFile = serde_json::from_str(&load("fips180_4_sha256.json")?)
            .map_err(|e| format!("parse fips180_4_sha256.json: {}", e))?;
        let blake2s: HashVectorFile = serde_json::from_str(&load("rfc7693_blake2s.json")?)
            .map_err(|e| format!("parse rfc7693_blake2s.json: {}", e))?;
        let x25519: X25519VectorFile = serde_json::from_str(&load("rfc7748_x25519.json")?)
            .map_err(|e| format!("parse rfc7748_x25519.json: {}", e))?;

        Ok(Self {
            noise,
            chachapoly,
            sha256,
            blake2s,
            x25519,
        })
    }

    pub fn total_vectors(&self) -> usize {
        self.noise.vectors.len()
            + self.chachapoly.vectors.len()
            + self.sha256.vectors.len()
            + self.blake2s.vectors.len()
            + self.x25519.vectors.len()
    }
}

pub fn default_vectors_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors")
}

// ---------------------------------------------------------------------------
// Hex helpers
// ---------------------------------------------------------------------------

pub fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    hex::decode(s).map_err(|e| format!("invalid hex '{}': {}", s, e))
}

pub fn decode_hex_32(s: &str) -> Result<[u8; 32], String> {
    let bytes = decode_hex(s)?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("expected 32 bytes, got {}", v.len()))
}

// ---------------------------------------------------------------------------
// Primitive verifiers (Rust reference implementations)
// ---------------------------------------------------------------------------

pub fn verify_chachapoly_vector(v: &ChaChaPolyVector) -> Result<(), String> {
    let key_bytes = decode_hex_32(&v.key)?;
    let nonce_bytes = decode_hex(&v.nonce)?;
    if nonce_bytes.len() != 12 {
        return Err(format!("{}: expected 12-byte nonce", v.name));
    }
    let aad = decode_hex(&v.aad)?;
    let pt = decode_hex(&v.plaintext)?;
    let expected_ct = decode_hex(&v.ciphertext)?;
    let expected_tag = decode_hex(&v.tag)?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
    let nonce = Nonce::from_slice(&nonce_bytes);

    let mut expected_combined = expected_ct.clone();
    expected_combined.extend_from_slice(&expected_tag);

    let actual_combined = cipher
        .encrypt(nonce, Payload { msg: &pt, aad: &aad })
        .map_err(|_| format!("{}: encrypt failed", v.name))?;

    if actual_combined != expected_combined {
        return Err(format!(
            "{}: encrypt mismatch\n  expected: {}\n  actual:   {}",
            v.name,
            hex::encode(&expected_combined),
            hex::encode(&actual_combined)
        ));
    }

    let decrypted = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &actual_combined,
                aad: &aad,
            },
        )
        .map_err(|_| format!("{}: decrypt failed", v.name))?;

    if decrypted != pt {
        return Err(format!("{}: decrypted plaintext mismatch", v.name));
    }

    // Verify authentication rejects a single-bit tag tamper
    let mut tampered = actual_combined;
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    if cipher
        .decrypt(
            nonce,
            Payload {
                msg: &tampered,
                aad: &aad,
            },
        )
        .is_ok()
    {
        return Err(format!("{}: tampered tag was not rejected", v.name));
    }

    Ok(())
}

pub fn verify_sha256_vector(v: &HashVector) -> Result<(), String> {
    let input = decode_hex(&v.input)?;
    let expected = decode_hex(&v.digest)?;
    let actual = Sha256::digest(&input);
    if actual.as_slice() != expected.as_slice() {
        return Err(format!(
            "{}: SHA-256 mismatch\n  expected: {}\n  actual:   {}",
            v.name,
            v.digest,
            hex::encode(actual)
        ));
    }
    Ok(())
}

pub fn verify_blake2s_vector(v: &HashVector) -> Result<(), String> {
    let input = decode_hex(&v.input)?;
    let expected = decode_hex(&v.digest)?;
    let actual = Blake2s256::digest(&input);
    if actual.as_slice() != expected.as_slice() {
        return Err(format!(
            "{}: BLAKE2s mismatch\n  expected: {}\n  actual:   {}",
            v.name,
            v.digest,
            hex::encode(actual)
        ));
    }
    Ok(())
}

pub fn verify_x25519_vector(v: &X25519Vector) -> Result<(), String> {
    let scalar = decode_hex_32(&v.scalar)?;
    let u_coord = decode_hex_32(&v.u_coordinate)?;
    let expected = decode_hex_32(&v.shared_secret)?;
    let actual = x25519(scalar, u_coord);
    if actual != expected {
        return Err(format!(
            "{}: X25519 mismatch\n  expected: {}\n  actual:   {}",
            v.name,
            v.shared_secret,
            hex::encode(actual)
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Noise Rev. 34 verifier (using `snow`)
// ---------------------------------------------------------------------------

pub fn verify_noise_vector_with_snow(v: &NoiseVector) -> Result<(), String> {
    let params: NoiseParams = v
        .protocol_name
        .parse()
        .map_err(|e| format!("{}: invalid protocol_name: {:?}", v.protocol_name, e))?;

    let init_psks_decoded: Vec<Vec<u8>> = if let Some(ref list) = v.init_psks {
        list.iter()
            .map(|s| decode_hex(s))
            .collect::<Result<_, _>>()?
    } else {
        Vec::new()
    };
    let resp_psks_decoded: Vec<Vec<u8>> = if let Some(ref list) = v.resp_psks {
        list.iter()
            .map(|s| decode_hex(s))
            .collect::<Result<_, _>>()?
    } else {
        Vec::new()
    };
    let init_s_bytes = v.init_static.as_deref().map(decode_hex).transpose()?;
    let resp_s_bytes = v.resp_static.as_deref().map(decode_hex).transpose()?;
    let init_rs_bytes = v.init_remote_static.as_deref().map(decode_hex).transpose()?;
    let resp_rs_bytes = v.resp_remote_static.as_deref().map(decode_hex).transpose()?;
    let init_e_bytes = v.init_ephemeral.as_deref().map(decode_hex).transpose()?;
    let resp_e_bytes = v.resp_ephemeral.as_deref().map(decode_hex).transpose()?;
    let init_prologue = decode_hex(&v.init_prologue)?;
    let resp_prologue = decode_hex(&v.resp_prologue)?;

    let mut init_builder = Builder::new(params.clone());
    let mut resp_builder = Builder::new(params.clone());

    if params.handshake.is_psk() {
        if init_psks_decoded.is_empty() || resp_psks_decoded.is_empty() {
            return Err(format!("{}: missing PSKs", v.protocol_name));
        }
        let mut psk_idx = 0;
        for modifier in params.handshake.modifiers.list.iter() {
            if let HandshakeModifier::Psk(n) = modifier {
                init_builder = init_builder.psk(*n, &init_psks_decoded[psk_idx]);
                resp_builder = resp_builder.psk(*n, &resp_psks_decoded[psk_idx]);
                psk_idx += 1;
            }
        }
    }

    if let Some(ref s) = init_s_bytes {
        init_builder = init_builder.local_private_key(s);
    }
    if let Some(ref s) = resp_s_bytes {
        resp_builder = resp_builder.local_private_key(s);
    }
    if let Some(ref rs) = init_rs_bytes {
        init_builder = init_builder.remote_public_key(rs);
    }
    if let Some(ref rs) = resp_rs_bytes {
        resp_builder = resp_builder.remote_public_key(rs);
    }
    if let Some(ref e) = init_e_bytes {
        init_builder = init_builder.fixed_ephemeral_key_for_testing_only(e);
    }
    if let Some(ref e) = resp_e_bytes {
        resp_builder = resp_builder.fixed_ephemeral_key_for_testing_only(e);
    }

    let mut init: HandshakeState = init_builder
        .prologue(&init_prologue)
        .build_initiator()
        .map_err(|e| format!("{}: build_initiator failed: {:?}", v.protocol_name, e))?;
    let mut resp: HandshakeState = resp_builder
        .prologue(&resp_prologue)
        .build_responder()
        .map_err(|e| format!("{}: build_responder failed: {:?}", v.protocol_name, e))?;

    let is_oneway = params.handshake.pattern.is_oneway();
    let mut sendbuf = vec![0u8; 65535];
    let mut recvbuf = vec![0u8; 65535];

    let mut iter = v.messages.iter().enumerate();

    // Handshake messages
    while !init.is_handshake_finished() {
        let (i, msg) = iter
            .next()
            .ok_or_else(|| format!("{}: ran out of handshake messages", v.protocol_name))?;
        let payload = decode_hex(&msg.payload)?;
        let expected_ct = decode_hex(&msg.ciphertext)?;

        let (sender, receiver) = if i % 2 == 0 {
            (&mut init, &mut resp)
        } else {
            (&mut resp, &mut init)
        };

        let len = sender
            .write_message(&payload, &mut sendbuf)
            .map_err(|e| format!("{}: msg {} write_message failed: {:?}", v.protocol_name, i, e))?;
        if &sendbuf[..len] != expected_ct.as_slice() {
            return Err(format!(
                "{}: msg {} ciphertext mismatch\n  expected: {}\n  actual:   {}",
                v.protocol_name,
                i,
                msg.ciphertext,
                hex::encode(&sendbuf[..len])
            ));
        }

        let rlen = receiver
            .read_message(&sendbuf[..len], &mut recvbuf)
            .map_err(|e| format!("{}: msg {} read_message failed: {:?}", v.protocol_name, i, e))?;
        if &recvbuf[..rlen] != payload.as_slice() {
            return Err(format!(
                "{}: msg {} decrypted payload mismatch",
                v.protocol_name, i
            ));
        }
    }

    // Verify handshake hash on both sides
    let init_h = init.get_handshake_hash().to_vec();
    let resp_h = resp.get_handshake_hash().to_vec();
    if init_h != resp_h {
        return Err(format!(
            "{}: initiator and responder handshake_hash differ",
            v.protocol_name
        ));
    }
    if let Some(ref expected_h_hex) = v.handshake_hash {
        let expected_h = decode_hex(expected_h_hex)?;
        if init_h != expected_h {
            return Err(format!(
                "{}: handshake_hash mismatch\n  expected: {}\n  actual:   {}",
                v.protocol_name,
                expected_h_hex,
                hex::encode(&init_h)
            ));
        }
    }

    // Transport messages
    let mut init_t = init
        .into_transport_mode()
        .map_err(|e| format!("{}: init into_transport_mode: {:?}", v.protocol_name, e))?;
    let mut resp_t = resp
        .into_transport_mode()
        .map_err(|e| format!("{}: resp into_transport_mode: {:?}", v.protocol_name, e))?;

    for (i, msg) in iter {
        let payload = decode_hex(&msg.payload)?;
        let expected_ct = decode_hex(&msg.ciphertext)?;

        let (sender, receiver) = if is_oneway || i % 2 == 0 {
            (&mut init_t, &mut resp_t)
        } else {
            (&mut resp_t, &mut init_t)
        };

        let len = sender
            .write_message(&payload, &mut sendbuf)
            .map_err(|e| format!("{}: transport msg {} write failed: {:?}", v.protocol_name, i, e))?;
        if &sendbuf[..len] != expected_ct.as_slice() {
            return Err(format!(
                "{}: transport msg {} ciphertext mismatch\n  expected: {}\n  actual:   {}",
                v.protocol_name,
                i,
                msg.ciphertext,
                hex::encode(&sendbuf[..len])
            ));
        }

        let rlen = receiver
            .read_message(&sendbuf[..len], &mut recvbuf)
            .map_err(|e| format!("{}: transport msg {} read failed: {:?}", v.protocol_name, i, e))?;
        if &recvbuf[..rlen] != payload.as_slice() {
            return Err(format!(
                "{}: transport msg {} decrypted payload mismatch",
                v.protocol_name, i
            ));
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Length-prefixed TCP framing (2-byte big-endian length + Noise message)
// ---------------------------------------------------------------------------

pub fn write_frame<W: Write>(w: &mut W, msg: &[u8]) -> io::Result<()> {
    if msg.len() > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Noise message too large: {} bytes", msg.len()),
        ));
    }
    let len_be = (msg.len() as u16).to_be_bytes();
    w.write_all(&len_be)?;
    w.write_all(msg)?;
    w.flush()?;
    Ok(())
}

pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut len_be = [0u8; 2];
    r.read_exact(&mut len_be)?;
    let len = u16::from_be_bytes(len_be) as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

// ---------------------------------------------------------------------------
// TCP Interop Peer (snow-based)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerRole {
    Initiator,
    Responder,
}

#[derive(Debug, Clone)]
pub struct PeerConfig {
    pub protocol: String,
    pub role: PeerRole,
    pub prologue: Vec<u8>,
    pub local_static: Option<[u8; 32]>,
    pub remote_static: Option<[u8; 32]>,
    pub psk: Option<[u8; 32]>,
    pub handshake_payloads: Vec<Vec<u8>>,
    pub transport_messages: Vec<Vec<u8>>,
    pub echo_transport: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerSessionSummary {
    pub protocol: String,
    pub role: PeerRole,
    pub handshake_hash: String,
    pub remote_static: Option<String>,
    pub received_handshake_payloads: Vec<String>,
    pub received_transport_payloads: Vec<String>,
    pub sent_transport_payloads: Vec<String>,
}

pub fn run_peer_over_stream<S: Read + Write>(
    stream: &mut S,
    cfg: &PeerConfig,
) -> Result<PeerSessionSummary, String> {
    let params: NoiseParams = cfg
        .protocol
        .parse()
        .map_err(|e| format!("invalid protocol '{}': {:?}", cfg.protocol, e))?;

    let generated_kp = if cfg.local_static.is_none() {
        Some(
            Builder::new(params.clone())
                .generate_keypair()
                .map_err(|e| format!("generate_keypair failed: {:?}", e))?,
        )
    } else {
        None
    };

    let mut builder = Builder::new(params.clone());

    if let Some(ref s) = cfg.local_static {
        builder = builder.local_private_key(s);
    } else if let Some(ref kp) = generated_kp {
        builder = builder.local_private_key(&kp.private);
    }

    if let Some(ref rs) = cfg.remote_static {
        builder = builder.remote_public_key(rs);
    }

    if params.handshake.is_psk() {
        let psk = cfg
            .psk
            .as_ref()
            .ok_or_else(|| format!("protocol '{}' requires a PSK", cfg.protocol))?;
        for modifier in params.handshake.modifiers.list.iter() {
            if let HandshakeModifier::Psk(n) = modifier {
                builder = builder.psk(*n, psk);
            }
        }
    }

    builder = builder.prologue(&cfg.prologue);

    let mut hs = match cfg.role {
        PeerRole::Initiator => builder
            .build_initiator()
            .map_err(|e| format!("build_initiator failed: {:?}", e))?,
        PeerRole::Responder => builder
            .build_responder()
            .map_err(|e| format!("build_responder failed: {:?}", e))?,
    };

    let mut sendbuf = vec![0u8; 65535];
    let mut recvbuf = vec![0u8; 65535];
    let mut hs_send_idx = 0usize;
    let mut received_handshake_payloads = Vec::new();

    while !hs.is_handshake_finished() {
        if hs.is_my_turn() {
            let payload: &[u8] = cfg
                .handshake_payloads
                .get(hs_send_idx)
                .map(|v| v.as_slice())
                .unwrap_or(&[]);
            hs_send_idx += 1;
            let len = hs
                .write_message(payload, &mut sendbuf)
                .map_err(|e| format!("handshake write_message failed: {:?}", e))?;
            write_frame(stream, &sendbuf[..len])
                .map_err(|e| format!("handshake write_frame failed: {}", e))?;
        } else {
            let frame = read_frame(stream)
                .map_err(|e| format!("handshake read_frame failed: {}", e))?;
            let len = hs
                .read_message(&frame, &mut recvbuf)
                .map_err(|e| format!("handshake read_message failed: {:?}", e))?;
            received_handshake_payloads.push(hex::encode(&recvbuf[..len]));
        }
    }

    let handshake_hash = hex::encode(hs.get_handshake_hash());
    let remote_static = hs.get_remote_static().map(hex::encode);

    let mut transport = hs
        .into_transport_mode()
        .map_err(|e| format!("into_transport_mode failed: {:?}", e))?;

    let mut received_transport_payloads = Vec::new();
    let mut sent_transport_payloads = Vec::new();

    let rounds = cfg.transport_messages.len();
    match cfg.role {
        PeerRole::Initiator => {
            for msg in &cfg.transport_messages {
                let len = transport
                    .write_message(msg, &mut sendbuf)
                    .map_err(|e| format!("transport write_message failed: {:?}", e))?;
                write_frame(stream, &sendbuf[..len])
                    .map_err(|e| format!("transport write_frame failed: {}", e))?;
                sent_transport_payloads.push(hex::encode(msg));

                let reply_frame = read_frame(stream)
                    .map_err(|e| format!("transport read_frame failed: {}", e))?;
                let rlen = transport
                    .read_message(&reply_frame, &mut recvbuf)
                    .map_err(|e| format!("transport read_message failed: {:?}", e))?;
                received_transport_payloads.push(hex::encode(&recvbuf[..rlen]));
            }
        }
        PeerRole::Responder => {
            for i in 0..rounds {
                let frame = read_frame(stream)
                    .map_err(|e| format!("transport read_frame failed: {}", e))?;
                let rlen = transport
                    .read_message(&frame, &mut recvbuf)
                    .map_err(|e| format!("transport read_message failed: {:?}", e))?;
                let received = recvbuf[..rlen].to_vec();
                received_transport_payloads.push(hex::encode(&received));

                let reply = if cfg.echo_transport {
                    received
                } else {
                    cfg.transport_messages[i].clone()
                };
                let len = transport
                    .write_message(&reply, &mut sendbuf)
                    .map_err(|e| format!("transport write_message failed: {:?}", e))?;
                write_frame(stream, &sendbuf[..len])
                    .map_err(|e| format!("transport write_frame failed: {}", e))?;
                sent_transport_payloads.push(hex::encode(&reply));
            }
        }
    }

    Ok(PeerSessionSummary {
        protocol: cfg.protocol.clone(),
        role: cfg.role,
        handshake_hash,
        remote_static,
        received_handshake_payloads,
        received_transport_payloads,
        sent_transport_payloads,
    })
}

// ---------------------------------------------------------------------------
// External binary verification client (stdin/stdout hex protocol)
// ---------------------------------------------------------------------------

pub struct ExternalVerifier {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
}

impl ExternalVerifier {
    pub fn spawn(program: &str, args: &[String]) -> Result<Self, String> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn '{}': {}", program, e))?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "failed to open child stdin".to_string())?;
        let stdout = BufReader::new(
            child
                .stdout
                .take()
                .ok_or_else(|| "failed to open child stdout".to_string())?,
        );

        Ok(Self {
            child,
            stdin,
            stdout,
        })
    }

    fn exchange(&mut self, line: &str) -> Result<String, String> {
        writeln!(self.stdin, "{}", line).map_err(|e| format!("write to external stdin: {}", e))?;
        self.stdin
            .flush()
            .map_err(|e| format!("flush external stdin: {}", e))?;
        let mut resp = String::new();
        let n = self
            .stdout
            .read_line(&mut resp)
            .map_err(|e| format!("read from external stdout: {}", e))?;
        if n == 0 {
            return Err("external process closed stdout unexpectedly".to_string());
        }
        Ok(resp.trim_end_matches(&['\r', '\n'][..]).to_string())
    }

    pub fn verify_sha256(&mut self, v: &HashVector) -> Result<(), String> {
        let input = if v.input.is_empty() { "-" } else { &v.input };
        let resp = self.exchange(&format!("SHA256 {}", input))?;
        let expected = format!("OK {}", v.digest);
        if resp != expected {
            return Err(format!(
                "{}: external SHA256 mismatch\n  expected: {}\n  actual:   {}",
                v.name, expected, resp
            ));
        }
        Ok(())
    }

    pub fn verify_blake2s(&mut self, v: &HashVector) -> Result<(), String> {
        let input = if v.input.is_empty() { "-" } else { &v.input };
        let resp = self.exchange(&format!("BLAKE2S {}", input))?;
        let expected = format!("OK {}", v.digest);
        if resp != expected {
            return Err(format!(
                "{}: external BLAKE2S mismatch\n  expected: {}\n  actual:   {}",
                v.name, expected, resp
            ));
        }
        Ok(())
    }

    pub fn verify_x25519(&mut self, v: &X25519Vector) -> Result<(), String> {
        let resp = self.exchange(&format!("X25519 {} {}", v.scalar, v.u_coordinate))?;
        let expected = format!("OK {}", v.shared_secret);
        if resp != expected {
            return Err(format!(
                "{}: external X25519 mismatch\n  expected: {}\n  actual:   {}",
                v.name, expected, resp
            ));
        }
        Ok(())
    }

    pub fn verify_chachapoly(&mut self, v: &ChaChaPolyVector) -> Result<(), String> {
        let aad = if v.aad.is_empty() { "-" } else { &v.aad };
        let pt = if v.plaintext.is_empty() {
            "-"
        } else {
            &v.plaintext
        };
        let combined = format!("{}{}", v.ciphertext, v.tag);

        let enc_resp = self.exchange(&format!(
            "CHACHAPOLY_ENCRYPT {} {} {} {}",
            v.key, v.nonce, aad, pt
        ))?;
        let expected_enc = format!("OK {}", combined);
        if enc_resp != expected_enc {
            return Err(format!(
                "{}: external CHACHAPOLY_ENCRYPT mismatch\n  expected: {}\n  actual:   {}",
                v.name, expected_enc, enc_resp
            ));
        }

        let dec_resp = self.exchange(&format!(
            "CHACHAPOLY_DECRYPT {} {} {} {}",
            v.key, v.nonce, aad, combined
        ))?;
        let expected_dec = format!("OK {}", pt);
        if dec_resp != expected_dec {
            return Err(format!(
                "{}: external CHACHAPOLY_DECRYPT mismatch\n  expected: {}\n  actual:   {}",
                v.name, expected_dec, dec_resp
            ));
        }
        Ok(())
    }

    pub fn verify_noise(&mut self, v: &NoiseVector) -> Result<(), String> {
        fn opt_field(opt: &Option<String>) -> &str {
            opt.as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("-")
        }
        fn hex_or_dash(s: &str) -> &str {
            if s.is_empty() {
                "-"
            } else {
                s
            }
        }
        fn psks_str(opt: &Option<Vec<String>>) -> String {
            match opt {
                Some(list) if !list.is_empty() => list.join(","),
                _ => "-".to_string(),
            }
        }

        let mut parts: Vec<String> = vec![
            "NOISE_VECTOR".to_string(),
            v.protocol_name.clone(),
            hex_or_dash(&v.init_prologue).to_string(),
            hex_or_dash(&v.resp_prologue).to_string(),
            opt_field(&v.init_static).to_string(),
            opt_field(&v.init_ephemeral).to_string(),
            opt_field(&v.init_remote_static).to_string(),
            opt_field(&v.resp_static).to_string(),
            opt_field(&v.resp_ephemeral).to_string(),
            opt_field(&v.resp_remote_static).to_string(),
            psks_str(&v.init_psks),
            psks_str(&v.resp_psks),
        ];
        for m in &v.messages {
            parts.push(hex_or_dash(&m.payload).to_string());
        }

        let resp = self.exchange(&parts.join(" "))?;
        let tokens: Vec<&str> = resp.split_whitespace().collect();
        if tokens.first().copied() != Some("OK") {
            return Err(format!("{}: external NOISE_VECTOR failed: {}", v.protocol_name, resp));
        }
        if tokens.len() != 2 + v.messages.len() {
            return Err(format!(
                "{}: expected {} tokens in response, got {}: {}",
                v.protocol_name,
                2 + v.messages.len(),
                tokens.len(),
                resp
            ));
        }
        if let Some(ref expected_h) = v.handshake_hash {
            if tokens[1] != expected_h {
                return Err(format!(
                    "{}: external handshake_hash mismatch\n  expected: {}\n  actual:   {}",
                    v.protocol_name, expected_h, tokens[1]
                ));
            }
        }
        for (i, m) in v.messages.iter().enumerate() {
            let actual_ct = tokens[2 + i];
            if actual_ct != m.ciphertext {
                return Err(format!(
                    "{}: external msg {} ciphertext mismatch\n  expected: {}\n  actual:   {}",
                    v.protocol_name, i, m.ciphertext, actual_ct
                ));
            }
        }
        Ok(())
    }

    pub fn shutdown(mut self) {
        let _ = writeln!(self.stdin, "QUIT");
        let _ = self.stdin.flush();
        drop(self.stdin);
        let _ = self.child.wait();
    }
}
