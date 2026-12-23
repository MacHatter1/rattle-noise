use clap::{Parser, ValueEnum};
use rattle_noise_interop::{
    decode_hex, decode_hex_32, run_peer_over_stream, PeerConfig, PeerRole,
};
use std::{
    net::{TcpListener, TcpStream},
    process::ExitCode,
};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliRole {
    Initiator,
    Responder,
}

impl From<CliRole> for PeerRole {
    fn from(r: CliRole) -> Self {
        match r {
            CliRole::Initiator => PeerRole::Initiator,
            CliRole::Responder => PeerRole::Responder,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "snow-peer",
    about = "Snow-based Noise Protocol Framework Rev. 34 TCP interop peer"
)]
struct Args {
    /// Role: initiator or responder
    #[arg(long, value_enum)]
    role: CliRole,

    /// TCP address to bind (responder) or connect to (initiator), e.g. 127.0.0.1:4242
    #[arg(long, default_value = "127.0.0.1:4242")]
    addr: String,

    /// Noise protocol name (e.g. Noise_XX_25519_ChaChaPoly_SHA256, Noise_XX_25519_ChaChaPoly_BLAKE2s, Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s)
    #[arg(long, default_value = "Noise_XX_25519_ChaChaPoly_SHA256")]
    protocol: String,

    /// Optional prologue bytes as hex
    #[arg(long, default_value = "")]
    prologue: String,

    /// Optional 32-byte local static private key as hex
    #[arg(long)]
    local_static: Option<String>,

    /// Optional 32-byte remote static public key as hex (required for IKpsk2 initiator)
    #[arg(long)]
    remote_static: Option<String>,

    /// Optional 32-byte pre-shared key as hex (required for PSK patterns such as IKpsk2)
    #[arg(long)]
    psk: Option<String>,

    /// Optional handshake payload(s) as hex (repeatable)
    #[arg(long)]
    handshake_payload: Vec<String>,

    /// Transport message(s) as UTF-8 strings (repeatable)
    #[arg(long)]
    message: Vec<String>,

    /// Transport message(s) as hex strings (repeatable, overrides --message if provided)
    #[arg(long)]
    message_hex: Vec<String>,

    /// Responder mode: echo each received transport payload back to initiator
    #[arg(long, default_value_t = false)]
    echo: bool,

    /// Expected received transport payload(s) as UTF-8 (repeatable; fails if mismatch)
    #[arg(long)]
    expect: Vec<String>,
}

fn main() -> ExitCode {
    let args = Args::parse();

    let prologue = match decode_hex(&args.prologue) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: --prologue: {}", e);
            return ExitCode::FAILURE;
        }
    };

    let local_static = match args.local_static.as_deref().map(decode_hex_32).transpose() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: --local-static: {}", e);
            return ExitCode::FAILURE;
        }
    };

    let remote_static = match args.remote_static.as_deref().map(decode_hex_32).transpose() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: --remote-static: {}", e);
            return ExitCode::FAILURE;
        }
    };

    let psk = match args.psk.as_deref().map(decode_hex_32).transpose() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: --psk: {}", e);
            return ExitCode::FAILURE;
        }
    };

    let mut handshake_payloads = Vec::new();
    for hp in &args.handshake_payload {
        match decode_hex(hp) {
            Ok(b) => handshake_payloads.push(b),
            Err(e) => {
                eprintln!("error: --handshake-payload: {}", e);
                return ExitCode::FAILURE;
            }
        }
    }

    let transport_messages: Vec<Vec<u8>> = if !args.message_hex.is_empty() {
        let mut out = Vec::new();
        for m in &args.message_hex {
            match decode_hex(m) {
                Ok(b) => out.push(b),
                Err(e) => {
                    eprintln!("error: --message-hex: {}", e);
                    return ExitCode::FAILURE;
                }
            }
        }
        out
    } else if !args.message.is_empty() {
        args.message.iter().map(|s| s.as_bytes().to_vec()).collect()
    } else {
        vec![
            b"hello-from-snow-1".to_vec(),
            b"hello-from-snow-2".to_vec(),
        ]
    };

    let cfg = PeerConfig {
        protocol: args.protocol,
        role: args.role.into(),
        prologue,
        local_static,
        remote_static,
        psk,
        handshake_payloads,
        transport_messages,
        echo_transport: args.echo,
    };

    let mut stream = match cfg.role {
        PeerRole::Responder => {
            let listener = match TcpListener::bind(&args.addr) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("error: bind {}: {}", args.addr, e);
                    return ExitCode::FAILURE;
                }
            };
            if let Ok(local_addr) = listener.local_addr() {
                eprintln!("LISTENING {}", local_addr);
            }
            match listener.accept() {
                Ok((s, peer)) => {
                    eprintln!("ACCEPTED {}", peer);
                    s
                }
                Err(e) => {
                    eprintln!("error: accept: {}", e);
                    return ExitCode::FAILURE;
                }
            }
        }
        PeerRole::Initiator => match TcpStream::connect(&args.addr) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: connect {}: {}", args.addr, e);
                return ExitCode::FAILURE;
            }
        },
    };

    let summary = match run_peer_over_stream(&mut stream, &cfg) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: session failed: {}", e);
            return ExitCode::FAILURE;
        }
    };

    if !args.expect.is_empty() {
        let expected_hex: Vec<String> = args
            .expect
            .iter()
            .map(|s| hex::encode(s.as_bytes()))
            .collect();
        if summary.received_transport_payloads != expected_hex {
            eprintln!(
                "error: received transport payload mismatch\n  expected: {:?}\n  actual:   {:?}",
                expected_hex, summary.received_transport_payloads
            );
            return ExitCode::FAILURE;
        }
    }

    match serde_json::to_string_pretty(&summary) {
        Ok(json) => println!("{}", json),
        Err(e) => {
            eprintln!("error: serialize summary: {}", e);
            return ExitCode::FAILURE;
        }
    }

    ExitCode::SUCCESS
}
