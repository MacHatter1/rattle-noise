use rattle_noise_interop::{
    decode_hex_32, default_vectors_dir, run_peer_over_stream, verify_blake2s_vector,
    verify_chachapoly_vector, verify_noise_vector_with_snow, verify_sha256_vector,
    verify_x25519_vector, PeerConfig, PeerRole, VectorSuite,
};
use std::{
    io::{BufRead, BufReader},
    net::{TcpListener, TcpStream},
    process::{Command, Stdio},
    thread,
};
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

#[test]
fn test_all_sha256_vectors() {
    let suite = VectorSuite::load_from_dir(&default_vectors_dir()).unwrap();
    assert!(!suite.sha256.vectors.is_empty());
    for v in &suite.sha256.vectors {
        verify_sha256_vector(v).unwrap_or_else(|e| panic!("SHA-256 vector failed: {}", e));
    }
}

#[test]
fn test_all_blake2s_vectors() {
    let suite = VectorSuite::load_from_dir(&default_vectors_dir()).unwrap();
    assert!(!suite.blake2s.vectors.is_empty());
    for v in &suite.blake2s.vectors {
        verify_blake2s_vector(v).unwrap_or_else(|e| panic!("BLAKE2s vector failed: {}", e));
    }
}

#[test]
fn test_all_x25519_vectors() {
    let suite = VectorSuite::load_from_dir(&default_vectors_dir()).unwrap();
    assert!(!suite.x25519.vectors.is_empty());
    for v in &suite.x25519.vectors {
        verify_x25519_vector(v).unwrap_or_else(|e| panic!("X25519 vector failed: {}", e));
    }
}

#[test]
fn test_all_chachapoly_vectors() {
    let suite = VectorSuite::load_from_dir(&default_vectors_dir()).unwrap();
    assert!(!suite.chachapoly.vectors.is_empty());
    for v in &suite.chachapoly.vectors {
        verify_chachapoly_vector(v).unwrap_or_else(|e| panic!("ChaChaPoly vector failed: {}", e));
    }
}

#[test]
fn test_all_noise_rev34_vectors_with_snow() {
    let suite = VectorSuite::load_from_dir(&default_vectors_dir()).unwrap();
    let required = [
        "Noise_NN_25519_ChaChaPoly_SHA256",
        "Noise_NK_25519_ChaChaPoly_SHA256",
        "Noise_XX_25519_ChaChaPoly_SHA256",
        "Noise_IK_25519_ChaChaPoly_SHA256",
        "Noise_XX_25519_ChaChaPoly_BLAKE2s",
        "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s",
    ];
    for req in &required {
        assert!(
            suite.noise.vectors.iter().any(|v| v.protocol_name == *req),
            "missing required Noise Rev. 34 vector: {}",
            req
        );
    }

    for v in &suite.noise.vectors {
        verify_noise_vector_with_snow(v)
            .unwrap_or_else(|e| panic!("Noise Rev. 34 vector failed: {}", e));
    }
}

fn run_tcp_self_interop(
    protocol: &str,
    init_static: [u8; 32],
    resp_static: [u8; 32],
    include_remote_static: bool,
    psk: Option<[u8; 32]>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral localhost port");
    let addr = listener.local_addr().unwrap();

    let resp_pub = x25519(resp_static, X25519_BASEPOINT_BYTES);
    let init_pub = x25519(init_static, X25519_BASEPOINT_BYTES);

    let init_msgs = vec![
        b"ping-1: rattle-noise interop".to_vec(),
        b"".to_vec(), // empty payload boundary check
        b"ping-3: final transport frame".to_vec(),
    ];
    let resp_msgs = vec![
        b"pong-1: acknowledged".to_vec(),
        b"pong-2: empty-payload-ok".to_vec(),
        b"".to_vec(),
    ];

    let resp_cfg = PeerConfig {
        protocol: protocol.to_string(),
        role: PeerRole::Responder,
        prologue: b"rattle-noise-interop-v1".to_vec(),
        local_static: Some(resp_static),
        remote_static: None,
        psk,
        handshake_payloads: vec![b"resp-hs".to_vec()],
        transport_messages: resp_msgs.clone(),
        echo_transport: false,
    };

    let init_cfg = PeerConfig {
        protocol: protocol.to_string(),
        role: PeerRole::Initiator,
        prologue: b"rattle-noise-interop-v1".to_vec(),
        local_static: Some(init_static),
        remote_static: if include_remote_static {
            Some(resp_pub)
        } else {
            None
        },
        psk,
        handshake_payloads: vec![b"init-hs-1".to_vec(), b"init-hs-2".to_vec()],
        transport_messages: init_msgs.clone(),
        echo_transport: false,
    };

    let server_handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        run_peer_over_stream(&mut stream, &resp_cfg).expect("responder session")
    });

    let mut client_stream = TcpStream::connect(addr).expect("connect");
    let init_summary = run_peer_over_stream(&mut client_stream, &init_cfg).expect("initiator session");
    let resp_summary = server_handle.join().expect("responder thread panicked");

    // Both peers must agree on handshake hash
    assert_eq!(init_summary.handshake_hash, resp_summary.handshake_hash);
    assert_eq!(init_summary.handshake_hash.len(), 64); // 32 bytes hex

    // Mutual static key authentication
    assert_eq!(init_summary.remote_static, Some(hex::encode(resp_pub)));
    assert_eq!(resp_summary.remote_static, Some(hex::encode(init_pub)));

    // Exact decrypted transport payloads on both sides
    let expected_init_hex: Vec<String> = init_msgs.iter().map(hex::encode).collect();
    let expected_resp_hex: Vec<String> = resp_msgs.iter().map(hex::encode).collect();
    assert_eq!(resp_summary.received_transport_payloads, expected_init_hex);
    assert_eq!(init_summary.received_transport_payloads, expected_resp_hex);
}

#[test]
fn test_snow_tcp_interop_xx_sha256() {
    let init_s = decode_hex_32("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1").unwrap();
    let resp_s = decode_hex_32("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893").unwrap();
    run_tcp_self_interop("Noise_XX_25519_ChaChaPoly_SHA256", init_s, resp_s, false, None);
}

#[test]
fn test_snow_tcp_interop_xx_blake2s() {
    let init_s = decode_hex_32("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1").unwrap();
    let resp_s = decode_hex_32("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893").unwrap();
    run_tcp_self_interop("Noise_XX_25519_ChaChaPoly_BLAKE2s", init_s, resp_s, false, None);
}

#[test]
fn test_snow_tcp_interop_ikpsk2_blake2s() {
    let init_s = decode_hex_32("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1").unwrap();
    let resp_s = decode_hex_32("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893").unwrap();
    let psk = decode_hex_32("54ac8239b6b065263d0c9543250209446251903d614d86274943033d082d2043").unwrap();
    run_tcp_self_interop(
        "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s",
        init_s,
        resp_s,
        true,
        Some(psk),
    );
}

#[test]
fn test_vector_check_cli_builtin_and_external_protocol() {
    let bin = env!("CARGO_BIN_EXE_vector-check");

    // 1. Built-in snow verification
    let out = Command::new(bin).output().expect("run vector-check");
    assert!(
        out.status.success(),
        "vector-check failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. External stdin/stdout hex protocol self-verification
    let out_ext = Command::new(bin)
        .args(["--external", bin, "--external-arg=--serve-protocol"])
        .output()
        .expect("run vector-check --external");
    assert!(
        out_ext.status.success(),
        "vector-check --external failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out_ext.stdout),
        String::from_utf8_lossy(&out_ext.stderr)
    );
}

#[test]
fn test_snow_peer_binary_tcp_e2e_ikpsk2() {
    let bin = env!("CARGO_BIN_EXE_snow-peer");
    let init_s = "e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1";
    let resp_s = "4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893";
    let resp_pub = hex::encode(x25519(
        decode_hex_32(resp_s).unwrap(),
        X25519_BASEPOINT_BYTES,
    ));
    let psk = "54ac8239b6b065263d0c9543250209446251903d614d86274943033d082d2043";

    let mut resp_child = Command::new(bin)
        .args([
            "--role",
            "responder",
            "--addr",
            "127.0.0.1:0",
            "--protocol",
            "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s",
            "--local-static",
            resp_s,
            "--psk",
            psk,
            "--echo",
            "--message",
            "unused-in-echo-1",
            "--message",
            "unused-in-echo-2",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn snow-peer responder");

    let stderr = resp_child.stderr.take().expect("responder stderr");
    let mut stderr_reader = BufReader::new(stderr);
    let mut line = String::new();
    stderr_reader
        .read_line(&mut line)
        .expect("read LISTENING line");
    let listen_addr = line
        .trim()
        .strip_prefix("LISTENING ")
        .unwrap_or_else(|| panic!("expected LISTENING <addr>, got: {}", line))
        .to_string();

    let init_out = Command::new(bin)
        .args([
            "--role",
            "initiator",
            "--addr",
            &listen_addr,
            "--protocol",
            "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s",
            "--local-static",
            init_s,
            "--remote-static",
            &resp_pub,
            "--psk",
            psk,
            "--message",
            "hello-ikpsk2-1",
            "--message",
            "hello-ikpsk2-2",
            "--expect",
            "hello-ikpsk2-1",
            "--expect",
            "hello-ikpsk2-2",
        ])
        .output()
        .expect("run snow-peer initiator");

    assert!(
        init_out.status.success(),
        "snow-peer initiator failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&init_out.stdout),
        String::from_utf8_lossy(&init_out.stderr)
    );

    let resp_out = resp_child.wait_with_output().expect("wait responder");
    assert!(
        resp_out.status.success(),
        "snow-peer responder failed:\nstdout: {}",
        String::from_utf8_lossy(&resp_out.stdout)
    );

    let init_json: serde_json::Value =
        serde_json::from_slice(&init_out.stdout).expect("parse init json");
    let resp_json: serde_json::Value =
        serde_json::from_slice(&resp_out.stdout).expect("parse resp json");
    assert_eq!(init_json["handshake_hash"], resp_json["handshake_hash"]);
}
