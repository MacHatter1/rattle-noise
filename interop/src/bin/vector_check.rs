use blake2::{Blake2s256, Digest};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use clap::Parser;
use rattle_noise_interop::{
    decode_hex, decode_hex_32, default_vectors_dir, verify_blake2s_vector,
    verify_chachapoly_vector, verify_noise_vector_with_snow, verify_sha256_vector,
    verify_x25519_vector, ExternalVerifier, VectorSuite,
};
use sha2::Sha256;
use snow::{
    params::{HandshakeModifier, NoiseParams},
    Builder,
};
use std::{
    io::{self, BufRead, Write},
    path::PathBuf,
    process::ExitCode,
};
use x25519_dalek::x25519;

#[derive(Parser, Debug)]
#[command(
    name = "vector-check",
    about = "Verify Noise Rev. 34 and cryptographic primitive KAT vectors against snow or an external binary"
)]
struct Args {
    /// Directory containing the JSON test vector files
    #[arg(long)]
    vectors_dir: Option<PathBuf>,

    /// Run verification against an external binary speaking the stdin/stdout hex protocol
    #[arg(long)]
    external: Option<String>,

    /// Extra arguments passed to the --external binary
    #[arg(long = "external-arg")]
    external_args: Vec<String>,

    /// Serve the stdin/stdout hex protocol using snow + Rust reference crypto (useful for self-testing)
    #[arg(long, default_value_t = false)]
    serve_protocol: bool,
}

fn parse_hex_or_dash(tok: &str) -> Result<Vec<u8>, String> {
    if tok == "-" {
        Ok(Vec::new())
    } else {
        decode_hex(tok)
    }
}

fn serve_hex_protocol() -> ExitCode {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(e) => {
                eprintln!("stdin error: {}", e);
                return ExitCode::FAILURE;
            }
        };
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        let resp = match tokens[0] {
            "QUIT" => break,
            "SHA256" if tokens.len() == 2 => match parse_hex_or_dash(tokens[1]) {
                Ok(data) => format!("OK {}", hex::encode(Sha256::digest(&data))),
                Err(e) => format!("ERR {}", e),
            },
            "BLAKE2S" if tokens.len() == 2 => match parse_hex_or_dash(tokens[1]) {
                Ok(data) => format!("OK {}", hex::encode(Blake2s256::digest(&data))),
                Err(e) => format!("ERR {}", e),
            },
            "X25519" if tokens.len() == 3 => {
                match (decode_hex_32(tokens[1]), decode_hex_32(tokens[2])) {
                    (Ok(k), Ok(u)) => format!("OK {}", hex::encode(x25519(k, u))),
                    (Err(e), _) | (_, Err(e)) => format!("ERR {}", e),
                }
            }
            "CHACHAPOLY_ENCRYPT" if tokens.len() == 5 => {
                match (
                    decode_hex_32(tokens[1]),
                    decode_hex(tokens[2]),
                    parse_hex_or_dash(tokens[3]),
                    parse_hex_or_dash(tokens[4]),
                ) {
                    (Ok(k), Ok(n), Ok(aad), Ok(pt)) if n.len() == 12 => {
                        let cipher = ChaCha20Poly1305::new(Key::from_slice(&k));
                        match cipher.encrypt(Nonce::from_slice(&n), Payload { msg: &pt, aad: &aad })
                        {
                            Ok(ct) => format!("OK {}", hex::encode(ct)),
                            Err(_) => "ERR encrypt_failed".to_string(),
                        }
                    }
                    _ => "ERR invalid_args".to_string(),
                }
            }
            "CHACHAPOLY_DECRYPT" if tokens.len() == 5 => {
                match (
                    decode_hex_32(tokens[1]),
                    decode_hex(tokens[2]),
                    parse_hex_or_dash(tokens[3]),
                    parse_hex_or_dash(tokens[4]),
                ) {
                    (Ok(k), Ok(n), Ok(aad), Ok(ct)) if n.len() == 12 => {
                        let cipher = ChaCha20Poly1305::new(Key::from_slice(&k));
                        match cipher.decrypt(Nonce::from_slice(&n), Payload { msg: &ct, aad: &aad })
                        {
                            Ok(pt) => {
                                if pt.is_empty() {
                                    "OK -".to_string()
                                } else {
                                    format!("OK {}", hex::encode(pt))
                                }
                            }
                            Err(_) => "ERR auth_failed".to_string(),
                        }
                    }
                    _ => "ERR invalid_args".to_string(),
                }
            }
            "NOISE_VECTOR" if tokens.len() >= 13 => handle_noise_vector_cmd(&tokens),
            _ => format!("ERR unknown_command {}", tokens[0]),
        };

        if writeln!(out, "{}", resp).is_err() || out.flush().is_err() {
            return ExitCode::FAILURE;
        }
    }

    ExitCode::SUCCESS
}

fn handle_noise_vector_cmd(tokens: &[&str]) -> String {
    let protocol_name = tokens[1];
    let params: NoiseParams = match protocol_name.parse() {
        Ok(p) => p,
        Err(e) => return format!("ERR invalid_protocol {:?}", e),
    };

    let init_prologue = match parse_hex_or_dash(tokens[2]) {
        Ok(v) => v,
        Err(e) => return format!("ERR {}", e),
    };
    let resp_prologue = match parse_hex_or_dash(tokens[3]) {
        Ok(v) => v,
        Err(e) => return format!("ERR {}", e),
    };

    let mut init_b = Builder::new(params.clone()).prologue(&init_prologue);
    let mut resp_b = Builder::new(params.clone()).prologue(&resp_prologue);

    let apply_opt = |tok: &str| -> Result<Option<Vec<u8>>, String> {
        if tok == "-" {
            Ok(None)
        } else {
            decode_hex(tok).map(Some)
        }
    };

    let init_s = match apply_opt(tokens[4]) {
        Ok(v) => v,
        Err(e) => return format!("ERR {}", e),
    };
    let init_e = match apply_opt(tokens[5]) {
        Ok(v) => v,
        Err(e) => return format!("ERR {}", e),
    };
    let init_rs = match apply_opt(tokens[6]) {
        Ok(v) => v,
        Err(e) => return format!("ERR {}", e),
    };
    let resp_s = match apply_opt(tokens[7]) {
        Ok(v) => v,
        Err(e) => return format!("ERR {}", e),
    };
    let resp_e = match apply_opt(tokens[8]) {
        Ok(v) => v,
        Err(e) => return format!("ERR {}", e),
    };
    let resp_rs = match apply_opt(tokens[9]) {
        Ok(v) => v,
        Err(e) => return format!("ERR {}", e),
    };

    if let Some(ref v) = init_s {
        init_b = init_b.local_private_key(v);
    }
    if let Some(ref v) = init_e {
        init_b = init_b.fixed_ephemeral_key_for_testing_only(v);
    }
    if let Some(ref v) = init_rs {
        init_b = init_b.remote_public_key(v);
    }
    if let Some(ref v) = resp_s {
        resp_b = resp_b.local_private_key(v);
    }
    if let Some(ref v) = resp_e {
        resp_b = resp_b.fixed_ephemeral_key_for_testing_only(v);
    }
    if let Some(ref v) = resp_rs {
        resp_b = resp_b.remote_public_key(v);
    }

    let init_psks: Vec<Vec<u8>> = if tokens[10] == "-" {
        Vec::new()
    } else {
        match tokens[10].split(',').map(decode_hex).collect() {
            Ok(v) => v,
            Err(e) => return format!("ERR {}", e),
        }
    };
    let resp_psks: Vec<Vec<u8>> = if tokens[11] == "-" {
        Vec::new()
    } else {
        match tokens[11].split(',').map(decode_hex).collect() {
            Ok(v) => v,
            Err(e) => return format!("ERR {}", e),
        }
    };

    if params.handshake.is_psk() {
        let mut idx = 0;
        for modifier in params.handshake.modifiers.list.iter() {
            if let HandshakeModifier::Psk(n) = modifier {
                init_b = init_b.psk(*n, &init_psks[idx]);
                resp_b = resp_b.psk(*n, &resp_psks[idx]);
                idx += 1;
            }
        }
    }

    let mut init = match init_b.build_initiator() {
        Ok(s) => s,
        Err(e) => return format!("ERR build_initiator {:?}", e),
    };
    let mut resp = match resp_b.build_responder() {
        Ok(s) => s,
        Err(e) => return format!("ERR build_responder {:?}", e),
    };

    let payloads: Vec<Vec<u8>> = match tokens[12..].iter().map(|t| parse_hex_or_dash(t)).collect() {
        Ok(v) => v,
        Err(e) => return format!("ERR {}", e),
    };

    let is_oneway = params.handshake.pattern.is_oneway();
    let mut sendbuf = vec![0u8; 65535];
    let mut recvbuf = vec![0u8; 65535];
    let mut cts = Vec::with_capacity(payloads.len());
    let mut iter = payloads.iter().enumerate();

    while !init.is_handshake_finished() {
        let (i, payload) = match iter.next() {
            Some(x) => x,
            None => return "ERR too_few_messages".to_string(),
        };
        let (s, r) = if i % 2 == 0 {
            (&mut init, &mut resp)
        } else {
            (&mut resp, &mut init)
        };
        let len = match s.write_message(payload, &mut sendbuf) {
            Ok(n) => n,
            Err(e) => return format!("ERR hs_write {:?}", e),
        };
        let rlen = match r.read_message(&sendbuf[..len], &mut recvbuf) {
            Ok(n) => n,
            Err(e) => return format!("ERR hs_read {:?}", e),
        };
        if &recvbuf[..rlen] != payload.as_slice() {
            return "ERR hs_payload_mismatch".to_string();
        }
        cts.push(hex::encode(&sendbuf[..len]));
    }

    let h = hex::encode(init.get_handshake_hash());

    let mut init_t = match init.into_transport_mode() {
        Ok(t) => t,
        Err(e) => return format!("ERR init_transport {:?}", e),
    };
    let mut resp_t = match resp.into_transport_mode() {
        Ok(t) => t,
        Err(e) => return format!("ERR resp_transport {:?}", e),
    };

    for (i, payload) in iter {
        let (s, r) = if is_oneway || i % 2 == 0 {
            (&mut init_t, &mut resp_t)
        } else {
            (&mut resp_t, &mut init_t)
        };
        let len = match s.write_message(payload, &mut sendbuf) {
            Ok(n) => n,
            Err(e) => return format!("ERR tr_write {:?}", e),
        };
        let rlen = match r.read_message(&sendbuf[..len], &mut recvbuf) {
            Ok(n) => n,
            Err(e) => return format!("ERR tr_read {:?}", e),
        };
        if &recvbuf[..rlen] != payload.as_slice() {
            return "ERR tr_payload_mismatch".to_string();
        }
        cts.push(hex::encode(&sendbuf[..len]));
    }

    format!("OK {} {}", h, cts.join(" "))
}

fn main() -> ExitCode {
    let args = Args::parse();

    if args.serve_protocol {
        return serve_hex_protocol();
    }

    let vectors_dir = args.vectors_dir.unwrap_or_else(default_vectors_dir);
    let suite = match VectorSuite::load_from_dir(&vectors_dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {}", e);
            return ExitCode::FAILURE;
        }
    };

    let mut failures = Vec::new();

    if let Some(ref ext_bin) = args.external {
        let mut ext = match ExternalVerifier::spawn(ext_bin, &args.external_args) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("error: {}", e);
                return ExitCode::FAILURE;
            }
        };

        for v in &suite.sha256.vectors {
            if let Err(e) = ext.verify_sha256(v) {
                failures.push(e);
            }
        }
        for v in &suite.blake2s.vectors {
            if let Err(e) = ext.verify_blake2s(v) {
                failures.push(e);
            }
        }
        for v in &suite.x25519.vectors {
            if let Err(e) = ext.verify_x25519(v) {
                failures.push(e);
            }
        }
        for v in &suite.chachapoly.vectors {
            if let Err(e) = ext.verify_chachapoly(v) {
                failures.push(e);
            }
        }
        for v in &suite.noise.vectors {
            if let Err(e) = ext.verify_noise(v) {
                failures.push(e);
            }
        }

        ext.shutdown();
    } else {
        for v in &suite.sha256.vectors {
            if let Err(e) = verify_sha256_vector(v) {
                failures.push(e);
            }
        }
        for v in &suite.blake2s.vectors {
            if let Err(e) = verify_blake2s_vector(v) {
                failures.push(e);
            }
        }
        for v in &suite.x25519.vectors {
            if let Err(e) = verify_x25519_vector(v) {
                failures.push(e);
            }
        }
        for v in &suite.chachapoly.vectors {
            if let Err(e) = verify_chachapoly_vector(v) {
                failures.push(e);
            }
        }
        for v in &suite.noise.vectors {
            if let Err(e) = verify_noise_vector_with_snow(v) {
                failures.push(e);
            }
        }
    }

    let target = args.external.as_deref().unwrap_or("snow (built-in)");
    println!(
        "vector-check [{}]: SHA-256={}, BLAKE2s={}, X25519={}, ChaChaPoly={}, NoiseRev34={} (total={})",
        target,
        suite.sha256.vectors.len(),
        suite.blake2s.vectors.len(),
        suite.x25519.vectors.len(),
        suite.chachapoly.vectors.len(),
        suite.noise.vectors.len(),
        suite.total_vectors(),
    );

    if failures.is_empty() {
        println!("PASS: all {} vectors verified.", suite.total_vectors());
        ExitCode::SUCCESS
    } else {
        eprintln!("FAIL: {} vector(s) failed:", failures.len());
        for f in &failures {
            eprintln!("  - {}", f);
        }
        ExitCode::FAILURE
    }
}
