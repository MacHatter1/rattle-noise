use rattle_noise_interop::{
    decode_hex, decode_hex_32, default_vectors_dir,
    rattle_rt::{
        blake2s,
        chacha20poly1305::{self, AeadError},
        cipher_state::CipherState,
        handshake_state::{
            patterns::{HandshakeKeys, Pattern, Role},
            suites::{Blake2sHash, ChaChaPolyCipher, Sha256Hash, X25519Dh},
            HandshakeCore,
        },
        sha256,
        traits::{Dh, Hash, NoiseError, MAX_MESSAGE_LEN, MAX_NONCE},
        x25519::{self, DhError},
    },
    read_frame, run_peer_over_stream, write_frame, NoiseVector, PeerConfig, PeerRole, VectorSuite,
};
use std::{
    net::{TcpListener, TcpStream},
    thread,
};

// ---------------------------------------------------------------------------
// 1. Primitive KATs directly against pure-Rattle `.rt` implementations
// ---------------------------------------------------------------------------

#[test]
fn test_rattle_rt_all_sha256_vectors() {
    let suite = VectorSuite::load_from_dir(&default_vectors_dir()).unwrap();
    assert_eq!(suite.sha256.vectors.len(), 7);
    for v in &suite.sha256.vectors {
        let input = decode_hex(&v.input).unwrap();
        let expected = decode_hex_32(&v.digest).unwrap();
        let actual = sha256::hash(&input);
        assert_eq!(
            actual,
            expected,
            "rattle-rt SHA-256 mismatch on '{}': expected {}, got {}",
            v.name,
            v.digest,
            hex::encode(actual)
        );
    }
}

#[test]
fn test_rattle_rt_all_blake2s_vectors() {
    let suite = VectorSuite::load_from_dir(&default_vectors_dir()).unwrap();
    assert_eq!(suite.blake2s.vectors.len(), 7);
    for v in &suite.blake2s.vectors {
        let input = decode_hex(&v.input).unwrap();
        let expected = decode_hex_32(&v.digest).unwrap();
        let actual = blake2s::hash(&input);
        assert_eq!(
            actual,
            expected,
            "rattle-rt BLAKE2s mismatch on '{}': expected {}, got {}",
            v.name,
            v.digest,
            hex::encode(actual)
        );
    }
}

#[test]
fn test_rattle_rt_all_x25519_vectors() {
    let suite = VectorSuite::load_from_dir(&default_vectors_dir()).unwrap();
    assert_eq!(suite.x25519.vectors.len(), 7);
    for v in &suite.x25519.vectors {
        let scalar = decode_hex_32(&v.scalar).unwrap();
        let u_coord = decode_hex_32(&v.u_coordinate).unwrap();
        let expected = decode_hex_32(&v.shared_secret).unwrap();

        let actual = x25519::x25519_raw(&scalar, &u_coord);
        assert_eq!(
            actual,
            expected,
            "rattle-rt X25519 mismatch on '{}': expected {}, got {}",
            v.name,
            v.shared_secret,
            hex::encode(actual)
        );

        // High-level `dh` must reject all-zero output and accept non-zero output
        if expected == [0u8; 32] {
            assert_eq!(
                x25519::dh(&scalar, &u_coord),
                Err(DhError::InvalidDhOutput),
                "rattle-rt X25519 dh() must reject all-zero output on '{}'",
                v.name
            );
        } else {
            assert_eq!(x25519::dh(&scalar, &u_coord), Ok(expected));
        }
    }
}

#[test]
fn test_rattle_rt_all_chachapoly_vectors() {
    let suite = VectorSuite::load_from_dir(&default_vectors_dir()).unwrap();
    assert_eq!(suite.chachapoly.vectors.len(), 5);
    for v in &suite.chachapoly.vectors {
        let key = decode_hex_32(&v.key).unwrap();
        let nonce_vec = decode_hex(&v.nonce).unwrap();
        let nonce: [u8; 12] = nonce_vec.try_into().unwrap();
        let aad = decode_hex(&v.aad).unwrap();
        let pt = decode_hex(&v.plaintext).unwrap();
        let expected_ct = decode_hex(&v.ciphertext).unwrap();
        let expected_tag: [u8; 16] = decode_hex(&v.tag).unwrap().try_into().unwrap();

        // Test raw RFC 8439 ChaCha20-Poly1305 primitives from crypto/chacha20poly1305/src/lib.rt
        let poly_block = chacha20poly1305::chacha20_block(&key, 0, &nonce);
        let mut poly_key = [0u8; 32];
        poly_key.copy_from_slice(&poly_block[..32]);

        let mut ct = vec![0u8; pt.len()];
        chacha20poly1305::chacha20_xor(&key, 1, &nonce, &pt, &mut ct);
        let tag = chacha20poly1305::poly1305_aead_mac(&poly_key, &aad, &ct);

        assert_eq!(
            ct, expected_ct,
            "rattle-rt ChaCha20 ciphertext mismatch on '{}'",
            v.name
        );
        assert_eq!(
            tag, expected_tag,
            "rattle-rt Poly1305 tag mismatch on '{}'",
            v.name
        );
        assert!(chacha20poly1305::ct_eq_16(&tag, &expected_tag));

        // For Noise-style nonces (first 4 bytes == 0), also verify high-level `encrypt`/`decrypt`
        if nonce[..4] == [0, 0, 0, 0] {
            let n = u64::from_le_bytes(nonce[4..12].try_into().unwrap());
            let mut out = vec![0u8; pt.len() + 16];
            let written = chacha20poly1305::encrypt(&key, n, &aad, &pt, &mut out).unwrap();
            assert_eq!(written, pt.len() + 16);
            assert_eq!(&out[..pt.len()], expected_ct.as_slice());
            assert_eq!(&out[pt.len()..], expected_tag.as_slice());

            let mut dec = vec![0u8; pt.len()];
            let rlen = chacha20poly1305::decrypt(&key, n, &aad, &out, &mut dec).unwrap();
            assert_eq!(rlen, pt.len());
            assert_eq!(dec, pt);

            // Tampered tag must fail and zero output buffer
            let mut tampered = out.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0x01;
            let mut dec_bad = vec![0xAAu8; pt.len()];
            assert_eq!(
                chacha20poly1305::decrypt(&key, n, &aad, &tampered, &mut dec_bad),
                Err(AeadError::AuthFailed)
            );
            assert!(dec_bad.iter().all(|&b| b == 0));
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Official Noise Rev. 34 Test Vectors against pure-Rattle `.rt` Core
// ---------------------------------------------------------------------------

fn run_rattle_noise_vector<H: Hash>(v: &NoiseVector, pattern: Pattern) {
    let init_prologue = decode_hex(&v.init_prologue).unwrap();
    let resp_prologue = decode_hex(&v.resp_prologue).unwrap();

    let init_keys = HandshakeKeys {
        s_priv: v.init_static.as_deref().map(|s| decode_hex_32(s).unwrap()),
        rs_pub: v
            .init_remote_static
            .as_deref()
            .map(|s| decode_hex_32(s).unwrap()),
        psk: v
            .init_psks
            .as_ref()
            .and_then(|ps| ps.first())
            .map(|s| decode_hex_32(s).unwrap()),
    };
    let resp_keys = HandshakeKeys {
        s_priv: v.resp_static.as_deref().map(|s| decode_hex_32(s).unwrap()),
        rs_pub: v
            .resp_remote_static
            .as_deref()
            .map(|s| decode_hex_32(s).unwrap()),
        psk: v
            .resp_psks
            .as_ref()
            .and_then(|ps| ps.first())
            .map(|s| decode_hex_32(s).unwrap()),
    };

    let init_e = v
        .init_ephemeral
        .as_deref()
        .map(|s| decode_hex_32(s).unwrap());
    let resp_e = v
        .resp_ephemeral
        .as_deref()
        .map(|s| decode_hex_32(s).unwrap());

    let mut init = HandshakeCore::<ChaChaPolyCipher, H, X25519Dh>::initialize(
        v.protocol_name.as_bytes(),
        pattern,
        Role::Initiator,
        &init_prologue,
        init_keys,
    )
    .unwrap_or_else(|e| panic!("{}: init failed: {:?}", v.protocol_name, e as u8));

    let mut resp = HandshakeCore::<ChaChaPolyCipher, H, X25519Dh>::initialize(
        v.protocol_name.as_bytes(),
        pattern,
        Role::Responder,
        &resp_prologue,
        resp_keys,
    )
    .unwrap_or_else(|e| panic!("{}: resp failed: {:?}", v.protocol_name, e as u8));

    let mut sendbuf = vec![0u8; MAX_MESSAGE_LEN];
    let mut recvbuf = vec![0u8; MAX_MESSAGE_LEN];
    let mut iter = v.messages.iter().enumerate();

    while !init.is_finished() {
        let (i, msg) = iter.next().unwrap();
        let payload = decode_hex(&msg.payload).unwrap();
        let expected_ct = decode_hex(&msg.ciphertext).unwrap();

        let (len, rlen) = if i % 2 == 0 {
            let l = init
                .write_message(&payload, init_e, &mut sendbuf)
                .unwrap_or_else(|e| panic!("{} msg {} write: {:?}", v.protocol_name, i, e as u8));
            let rl = resp
                .read_message(&sendbuf[..l], &mut recvbuf)
                .unwrap_or_else(|e| panic!("{} msg {} read: {:?}", v.protocol_name, i, e as u8));
            (l, rl)
        } else {
            let l = resp
                .write_message(&payload, resp_e, &mut sendbuf)
                .unwrap_or_else(|e| panic!("{} msg {} write: {:?}", v.protocol_name, i, e as u8));
            let rl = init
                .read_message(&sendbuf[..l], &mut recvbuf)
                .unwrap_or_else(|e| panic!("{} msg {} read: {:?}", v.protocol_name, i, e as u8));
            (l, rl)
        };

        assert_eq!(
            &sendbuf[..len],
            expected_ct.as_slice(),
            "{}: handshake msg {} ciphertext mismatch\n  expected: {}\n  actual:   {}",
            v.protocol_name,
            i,
            msg.ciphertext,
            hex::encode(&sendbuf[..len])
        );
        assert_eq!(
            &recvbuf[..rlen],
            payload.as_slice(),
            "{}: handshake msg {} decrypted payload mismatch",
            v.protocol_name,
            i
        );
    }

    assert!(resp.is_finished());
    assert_eq!(init.get_handshake_hash(), resp.get_handshake_hash());
    if let Some(ref expected_h) = v.handshake_hash {
        assert_eq!(
            hex::encode(init.get_handshake_hash()),
            *expected_h,
            "{}: handshake_hash mismatch",
            v.protocol_name
        );
    }

    let mut init_t = init.into_transport().unwrap();
    let mut resp_t = resp.into_transport().unwrap();

    for (i, msg) in iter {
        let payload = decode_hex(&msg.payload).unwrap();
        let expected_ct = decode_hex(&msg.ciphertext).unwrap();

        let (len, rlen) = if i % 2 == 0 {
            let l = init_t.write_message(&payload, &mut sendbuf).unwrap();
            let rl = resp_t.read_message(&sendbuf[..l], &mut recvbuf).unwrap();
            (l, rl)
        } else {
            let l = resp_t.write_message(&payload, &mut sendbuf).unwrap();
            let rl = init_t.read_message(&sendbuf[..l], &mut recvbuf).unwrap();
            (l, rl)
        };

        assert_eq!(
            &sendbuf[..len],
            expected_ct.as_slice(),
            "{}: transport msg {} ciphertext mismatch",
            v.protocol_name,
            i
        );
        assert_eq!(
            &recvbuf[..rlen],
            payload.as_slice(),
            "{}: transport msg {} decrypted payload mismatch",
            v.protocol_name,
            i
        );
    }
}

#[test]
fn test_rattle_rt_all_noise_rev34_vectors() {
    let suite = VectorSuite::load_from_dir(&default_vectors_dir()).unwrap();
    let mut verified_count = 0usize;

    for v in &suite.noise.vectors {
        let parts: Vec<&str> = v.protocol_name.split('_').collect();
        let pattern = match parts[1] {
            "NN" => Pattern::NN,
            "NK" => Pattern::NK,
            "XX" => Pattern::XX,
            "IK" => Pattern::IK,
            "IKpsk2" => Pattern::IKpsk2,
            _ => continue, // e.g. XXpsk3 not in the 5-pattern DESIGN.md scope
        };
        match parts[4] {
            "SHA256" => run_rattle_noise_vector::<Sha256Hash>(v, pattern),
            "BLAKE2s" => run_rattle_noise_vector::<Blake2sHash>(v, pattern),
            other => panic!("unexpected hash {}", other),
        }
        verified_count += 1;
    }

    // All 10 vectors covering NN, NK, XX, IK, IKpsk2 x {SHA256, BLAKE2s}
    assert_eq!(verified_count, 10);
}

// ---------------------------------------------------------------------------
// 3. Live Localhost TCP Interop: Pure-Rattle `.rt` <-> Rust `snow` (Both Directions)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn run_rattle_tcp_peer<H: Hash>(
    stream: &mut TcpStream,
    protocol: &str,
    pattern: Pattern,
    role: Role,
    prologue: &[u8],
    keys: HandshakeKeys,
    ephemeral: [u8; 32],
    hs_payloads: &[&[u8]],
    tx_msgs: &[&[u8]],
) -> ([u8; 32], Option<[u8; 32]>, Vec<Vec<u8>>) {
    let mut hs = HandshakeCore::<ChaChaPolyCipher, H, X25519Dh>::initialize(
        protocol.as_bytes(),
        pattern,
        role,
        prologue,
        keys,
    )
    .expect("rattle-rt initialize");

    let mut sendbuf = vec![0u8; MAX_MESSAGE_LEN];
    let mut recvbuf = vec![0u8; MAX_MESSAGE_LEN];
    let mut hs_send_idx = 0usize;

    while !hs.is_finished() {
        let my_turn = match role {
            Role::Initiator => hs.step().is_multiple_of(2),
            Role::Responder => hs.step() % 2 == 1,
        };
        if my_turn {
            let p = hs_payloads.get(hs_send_idx).copied().unwrap_or(&[]);
            hs_send_idx += 1;
            let len = hs
                .write_message(p, Some(ephemeral), &mut sendbuf)
                .expect("rattle-rt hs write");
            write_frame(stream, &sendbuf[..len]).expect("write_frame");
        } else {
            let frame = read_frame(stream).expect("read_frame");
            let _ = hs
                .read_message(&frame, &mut recvbuf)
                .expect("rattle-rt hs read");
        }
    }

    let h = hs.get_handshake_hash();
    let rs = hs.remote_static();
    let mut tr = hs.into_transport().expect("into_transport");
    let mut rx_msgs = Vec::new();

    match role {
        Role::Initiator => {
            for m in tx_msgs {
                let len = tr.write_message(m, &mut sendbuf).expect("tr write");
                write_frame(stream, &sendbuf[..len]).expect("write_frame");
                let frame = read_frame(stream).expect("read_frame");
                let rlen = tr.read_message(&frame, &mut recvbuf).expect("tr read");
                rx_msgs.push(recvbuf[..rlen].to_vec());
            }
        }
        Role::Responder => {
            for m in tx_msgs {
                let frame = read_frame(stream).expect("read_frame");
                let rlen = tr.read_message(&frame, &mut recvbuf).expect("tr read");
                rx_msgs.push(recvbuf[..rlen].to_vec());
                let len = tr.write_message(m, &mut sendbuf).expect("tr write");
                write_frame(stream, &sendbuf[..len]).expect("write_frame");
            }
        }
    }

    (h, rs, rx_msgs)
}

fn check_rattle_vs_snow_both_directions<H: Hash + Send + 'static>(
    protocol: &'static str,
    pattern: Pattern,
    include_remote_static: bool,
    psk: Option<[u8; 32]>,
) {
    let init_s =
        decode_hex_32("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1").unwrap();
    let resp_s =
        decode_hex_32("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893").unwrap();
    let init_pub = X25519Dh::derive_public(&init_s);
    let resp_pub = X25519Dh::derive_public(&resp_s);
    let rt_eph =
        decode_hex_32("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a").unwrap();
    let prologue = b"rattle-vs-snow-tcp-interop";

    let init_tx: Vec<Vec<u8>> = vec![
        b"from-initiator-1".to_vec(),
        b"".to_vec(),
        b"from-initiator-3-final".to_vec(),
    ];
    let resp_tx: Vec<Vec<u8>> = vec![
        b"from-responder-1".to_vec(),
        b"from-responder-2".to_vec(),
        b"".to_vec(),
    ];

    // Direction A: pure-Rattle `.rt` Initiator <-> Rust `snow` Responder
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let snow_cfg = PeerConfig {
            protocol: protocol.to_string(),
            role: PeerRole::Responder,
            prologue: prologue.to_vec(),
            local_static: Some(resp_s),
            remote_static: None,
            psk,
            handshake_payloads: vec![b"snow-resp-hs".to_vec()],
            transport_messages: resp_tx.clone(),
            echo_transport: false,
        };
        let handle = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            run_peer_over_stream(&mut s, &snow_cfg).unwrap()
        });

        let mut stream = TcpStream::connect(addr).unwrap();
        let tx_refs: Vec<&[u8]> = init_tx.iter().map(|v| v.as_slice()).collect();
        let (rt_h, rt_rs, rt_rx) = run_rattle_tcp_peer::<H>(
            &mut stream,
            protocol,
            pattern,
            Role::Initiator,
            prologue,
            HandshakeKeys {
                s_priv: Some(init_s),
                rs_pub: if include_remote_static {
                    Some(resp_pub)
                } else {
                    None
                },
                psk,
            },
            rt_eph,
            &[b"rt-init-hs-1", b"rt-init-hs-2"],
            &tx_refs,
        );
        let snow_sum = handle.join().unwrap();

        assert_eq!(hex::encode(rt_h), snow_sum.handshake_hash);
        assert_eq!(rt_rs, Some(resp_pub));
        assert_eq!(snow_sum.remote_static, Some(hex::encode(init_pub)));
        assert_eq!(rt_rx, resp_tx);
        let expected_init_hex: Vec<String> = init_tx.iter().map(hex::encode).collect();
        assert_eq!(snow_sum.received_transport_payloads, expected_init_hex);
    }

    // Direction B: Rust `snow` Initiator <-> pure-Rattle `.rt` Responder
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let resp_tx_clone = resp_tx.clone();
        let handle = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let tx_refs: Vec<&[u8]> = resp_tx_clone.iter().map(|v| v.as_slice()).collect();
            run_rattle_tcp_peer::<H>(
                &mut s,
                protocol,
                pattern,
                Role::Responder,
                prologue,
                HandshakeKeys {
                    s_priv: Some(resp_s),
                    rs_pub: None,
                    psk,
                },
                rt_eph,
                &[b"rt-resp-hs"],
                &tx_refs,
            )
        });

        let mut stream = TcpStream::connect(addr).unwrap();
        let snow_cfg = PeerConfig {
            protocol: protocol.to_string(),
            role: PeerRole::Initiator,
            prologue: prologue.to_vec(),
            local_static: Some(init_s),
            remote_static: if include_remote_static {
                Some(resp_pub)
            } else {
                None
            },
            psk,
            handshake_payloads: vec![b"snow-init-hs-1".to_vec(), b"snow-init-hs-2".to_vec()],
            transport_messages: init_tx.clone(),
            echo_transport: false,
        };
        let snow_sum = run_peer_over_stream(&mut stream, &snow_cfg).unwrap();
        let (rt_h, rt_rs, rt_rx) = handle.join().unwrap();

        assert_eq!(hex::encode(rt_h), snow_sum.handshake_hash);
        assert_eq!(rt_rs, Some(init_pub));
        assert_eq!(snow_sum.remote_static, Some(hex::encode(resp_pub)));
        assert_eq!(rt_rx, init_tx);
        let expected_resp_hex: Vec<String> = resp_tx.iter().map(hex::encode).collect();
        assert_eq!(snow_sum.received_transport_payloads, expected_resp_hex);
    }
}

#[test]
fn test_rattle_rt_tcp_interop_xx_sha256_vs_snow() {
    check_rattle_vs_snow_both_directions::<Sha256Hash>(
        "Noise_XX_25519_ChaChaPoly_SHA256",
        Pattern::XX,
        false,
        None,
    );
}

#[test]
fn test_rattle_rt_tcp_interop_xx_blake2s_vs_snow() {
    check_rattle_vs_snow_both_directions::<Blake2sHash>(
        "Noise_XX_25519_ChaChaPoly_BLAKE2s",
        Pattern::XX,
        false,
        None,
    );
}

#[test]
fn test_rattle_rt_tcp_interop_ikpsk2_blake2s_vs_snow() {
    let psk =
        decode_hex_32("54ac8239b6b065263d0c9543250209446251903d614d86274943033d082d2043").unwrap();
    check_rattle_vs_snow_both_directions::<Blake2sHash>(
        "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s",
        Pattern::IKpsk2,
        true,
        Some(psk),
    );
}

// ---------------------------------------------------------------------------
// 4. Adversarial & Boundary Tests on Pure-Rattle `.rt` Implementation
// ---------------------------------------------------------------------------

#[test]
fn test_rattle_rt_adversarial_and_boundaries() {
    // (a) CipherState: rekey on empty key -> Err(EmptyKey), n == MAX_NONCE -> Err(NonceExhausted)
    let mut cs_empty = CipherState::<ChaChaPolyCipher>::initialize_key(None);
    assert!(!cs_empty.has_key());
    assert_eq!(cs_empty.rekey(), Err(NoiseError::EmptyKey));

    let key = [0x42u8; 32];
    let mut cs = CipherState::<ChaChaPolyCipher>::initialize_key(Some(key));
    cs.set_nonce(7);
    cs.rekey().unwrap();
    assert_eq!(cs.nonce(), 7, "rekey() must preserve nonce n");

    // Nonce exhaustion at MAX_NONCE (2^64 - 1)
    cs.set_nonce(MAX_NONCE);
    let mut buf = [0u8; 64];
    assert_eq!(
        cs.encrypt_with_ad(&[], b"hi", &mut buf),
        Err(NoiseError::NonceExhausted)
    );
    assert_eq!(cs.nonce(), MAX_NONCE);
    assert_eq!(
        cs.decrypt_with_ad(&[], &[0u8; 18], &mut buf),
        Err(NoiseError::NonceExhausted)
    );
    assert_eq!(cs.nonce(), MAX_NONCE);

    // (b) Low-order all-zero X25519 point rejected
    let zero_pt = [0u8; 32];
    assert_eq!(
        X25519Dh::dh(&key, &zero_pt),
        Err(NoiseError::InvalidDhOutput)
    );

    // (c) Handshake turn-order & atomic rollback on tampered handshake message
    let init_s = [0x11u8; 32];
    let resp_s = [0x22u8; 32];
    let init_e = [0x33u8; 32];
    let resp_e = [0x44u8; 32];

    let mut init = HandshakeCore::<ChaChaPolyCipher, Sha256Hash, X25519Dh>::initialize(
        b"Noise_XX_25519_ChaChaPoly_SHA256",
        Pattern::XX,
        Role::Initiator,
        b"adv-test",
        HandshakeKeys {
            s_priv: Some(init_s),
            rs_pub: None,
            psk: None,
        },
    )
    .unwrap();
    let mut resp = HandshakeCore::<ChaChaPolyCipher, Sha256Hash, X25519Dh>::initialize(
        b"Noise_XX_25519_ChaChaPoly_SHA256",
        Pattern::XX,
        Role::Responder,
        b"adv-test",
        HandshakeKeys {
            s_priv: Some(resp_s),
            rs_pub: None,
            psk: None,
        },
    )
    .unwrap();

    let mut msg1 = vec![0u8; MAX_MESSAGE_LEN];
    let mut msg2 = vec![0u8; MAX_MESSAGE_LEN];
    let mut msg3 = vec![0u8; MAX_MESSAGE_LEN];
    let mut out = vec![0u8; MAX_MESSAGE_LEN];

    // Wrong turn: responder tries to write first, initiator tries to read first
    assert_eq!(
        resp.write_message(b"", Some(resp_e), &mut msg1),
        Err(NoiseError::InvalidPatternState)
    );
    assert_eq!(
        init.read_message(b"", &mut out),
        Err(NoiseError::InvalidPatternState)
    );

    // Oversized 65536-byte payload rejected before mutating state
    let huge = vec![0xABu8; 65536];
    assert_eq!(
        init.write_message(&huge, Some(init_e), &mut msg1),
        Err(NoiseError::MessageTooLong)
    );
    assert_eq!(init.step(), 0);

    // Valid msg 1 & msg 2
    let l1 = init.write_message(b"", Some(init_e), &mut msg1).unwrap();
    let r1 = resp.read_message(&msg1[..l1], &mut out).unwrap();
    assert_eq!(r1, 0);

    let l2 = resp.write_message(b"m2", Some(resp_e), &mut msg2).unwrap();

    // Tamper msg2 tag: init must reject with AuthFailed AND preserve state atomically
    let h_before = init.get_handshake_hash();
    let step_before = init.step();
    let mut bad_msg2 = msg2[..l2].to_vec();
    let last = bad_msg2.len() - 1;
    bad_msg2[last] ^= 0x80;
    assert_eq!(
        init.read_message(&bad_msg2, &mut out),
        Err(NoiseError::AuthFailed)
    );
    assert_eq!(init.step(), step_before);
    assert_eq!(init.get_handshake_hash(), h_before);

    // Now feed the real msg2 -> must succeed!
    let r2 = init.read_message(&msg2[..l2], &mut out).unwrap();
    assert_eq!(&out[..r2], b"m2");

    // Premature into_transport before msg3 -> Err(InvalidPatternState)
    assert!(init.into_transport().is_err());

    let l3 = init.write_message(b"m3", None, &mut msg3).unwrap();
    let r3 = resp.read_message(&msg3[..l3], &mut out).unwrap();
    assert_eq!(&out[..r3], b"m3");

    // (d) Transport adversarial tests: tamper, replay, out-of-order, oversized, empty
    let mut init_t = init.into_transport().unwrap();
    let mut resp_t = resp.into_transport().unwrap();

    // Oversized transport plaintext (65520 > 65519) -> Err(MessageTooLong), tx_nonce unchanged
    let over_pt = vec![0u8; 65520];
    assert_eq!(
        init_t.write_message(&over_pt, &mut msg1),
        Err(NoiseError::MessageTooLong)
    );
    assert_eq!(init_t.tx_nonce(), 0);

    // Empty transport payload round-trip (nonce 0)
    let c0_len = init_t.write_message(b"", &mut msg1).unwrap();
    assert_eq!(c0_len, 16);
    let c0 = msg1[..c0_len].to_vec();

    // Message 1 (nonce 1) and Message 2 (nonce 2)
    let c1_len = init_t.write_message(b"packet-1", &mut msg2).unwrap();
    let c1 = msg2[..c1_len].to_vec();
    let c2_len = init_t.write_message(b"packet-2", &mut msg3).unwrap();
    let c2 = msg3[..c2_len].to_vec();

    // Out-of-order delivery (c1 before c0) -> Err(AuthFailed), rx_nonce stays 0
    assert_eq!(
        resp_t.read_message(&c1, &mut out),
        Err(NoiseError::AuthFailed)
    );
    assert_eq!(resp_t.rx_nonce(), 0);

    // Tampered c0 -> Err(AuthFailed), rx_nonce stays 0
    let mut bad_c0 = c0.clone();
    bad_c0[0] ^= 0x01;
    assert_eq!(
        resp_t.read_message(&bad_c0, &mut out),
        Err(NoiseError::AuthFailed)
    );
    assert_eq!(resp_t.rx_nonce(), 0);

    // Valid c0 succeeds -> rx_nonce becomes 1
    let p0_len = resp_t.read_message(&c0, &mut out).unwrap();
    assert_eq!(p0_len, 0);
    assert_eq!(resp_t.rx_nonce(), 1);

    // Replay of c0 -> Err(AuthFailed), rx_nonce stays 1
    assert_eq!(
        resp_t.read_message(&c0, &mut out),
        Err(NoiseError::AuthFailed)
    );
    assert_eq!(resp_t.rx_nonce(), 1);

    // Valid c1 & c2 succeed in order
    let p1_len = resp_t.read_message(&c1, &mut out).unwrap();
    assert_eq!(&out[..p1_len], b"packet-1");
    let p2_len = resp_t.read_message(&c2, &mut out).unwrap();
    assert_eq!(&out[..p2_len], b"packet-2");
    assert_eq!(resp_t.rx_nonce(), 3);
}
