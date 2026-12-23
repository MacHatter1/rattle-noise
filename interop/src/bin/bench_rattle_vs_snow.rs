use rattle_noise_interop::{
    decode_hex_32,
    rattle_rt::{
        handshake_state::{
            patterns::{HandshakeKeys, Pattern, Role},
            suites::{Blake2sHash, ChaChaPolyCipher, Sha256Hash, X25519Dh},
            HandshakeCore,
        },
        traits::{Dh, Hash, MAX_MESSAGE_LEN},
    },
};
use snow::{params::NoiseParams, Builder};
use std::time::Instant;

#[allow(clippy::too_many_arguments)]
fn bench_rattle_handshake<H: Hash>(
    protocol: &[u8],
    pattern: Pattern,
    init_s: [u8; 32],
    resp_s: [u8; 32],
    init_e: [u8; 32],
    resp_e: [u8; 32],
    psk: Option<[u8; 32]>,
    iters: usize,
) -> f64 {
    let resp_pub = X25519Dh::derive_public(&resp_s);
    let mut b1 = vec![0u8; MAX_MESSAGE_LEN];
    let mut b2 = vec![0u8; MAX_MESSAGE_LEN];
    let mut out = vec![0u8; MAX_MESSAGE_LEN];

    let start = Instant::now();
    for _ in 0..iters {
        let mut init = HandshakeCore::<ChaChaPolyCipher, H, X25519Dh>::initialize(
            protocol,
            pattern,
            Role::Initiator,
            b"",
            HandshakeKeys {
                s_priv: Some(init_s),
                rs_pub: if matches!(pattern, Pattern::IK | Pattern::IKpsk2 | Pattern::NK) {
                    Some(resp_pub)
                } else {
                    None
                },
                psk,
            },
        )
        .unwrap();
        let mut resp = HandshakeCore::<ChaChaPolyCipher, H, X25519Dh>::initialize(
            protocol,
            pattern,
            Role::Responder,
            b"",
            HandshakeKeys {
                s_priv: Some(resp_s),
                rs_pub: None,
                psk,
            },
        )
        .unwrap();

        let l1 = init.write_message(b"", Some(init_e), &mut b1).unwrap();
        let _ = resp.read_message(&b1[..l1], &mut out).unwrap();
        let l2 = resp.write_message(b"", Some(resp_e), &mut b2).unwrap();
        let _ = init.read_message(&b2[..l2], &mut out).unwrap();
        if matches!(pattern, Pattern::XX) {
            let l3 = init.write_message(b"", None, &mut b1).unwrap();
            let _ = resp.read_message(&b1[..l3], &mut out).unwrap();
        }
        let _ = init.into_transport().unwrap();
        let _ = resp.into_transport().unwrap();
    }
    let elapsed = start.elapsed();
    (elapsed.as_secs_f64() * 1_000_000.0) / (iters as f64)
}

fn bench_snow_handshake(
    protocol: &str,
    init_s: [u8; 32],
    resp_s: [u8; 32],
    init_e: [u8; 32],
    resp_e: [u8; 32],
    psk: Option<[u8; 32]>,
    iters: usize,
) -> f64 {
    let params: NoiseParams = protocol.parse().unwrap();
    let resp_pub = X25519Dh::derive_public(&resp_s);
    let mut b1 = vec![0u8; MAX_MESSAGE_LEN];
    let mut b2 = vec![0u8; MAX_MESSAGE_LEN];
    let mut out = vec![0u8; MAX_MESSAGE_LEN];

    let start = Instant::now();
    for _ in 0..iters {
        let mut ib = Builder::new(params.clone())
            .local_private_key(&init_s)
            .fixed_ephemeral_key_for_testing_only(&init_e);
        let mut rb = Builder::new(params.clone())
            .local_private_key(&resp_s)
            .fixed_ephemeral_key_for_testing_only(&resp_e);
        if protocol.contains("IK") {
            ib = ib.remote_public_key(&resp_pub);
        }
        if let Some(ref p) = psk {
            ib = ib.psk(2, p);
            rb = rb.psk(2, p);
        }
        let mut init = ib.build_initiator().unwrap();
        let mut resp = rb.build_responder().unwrap();

        let l1 = init.write_message(b"", &mut b1).unwrap();
        let _ = resp.read_message(&b1[..l1], &mut out).unwrap();
        let l2 = resp.write_message(b"", &mut b2).unwrap();
        let _ = init.read_message(&b2[..l2], &mut out).unwrap();
        if !init.is_handshake_finished() {
            let l3 = init.write_message(b"", &mut b1).unwrap();
            let _ = resp.read_message(&b1[..l3], &mut out).unwrap();
        }
        let _ = init.into_transport_mode().unwrap();
        let _ = resp.into_transport_mode().unwrap();
    }
    let elapsed = start.elapsed();
    (elapsed.as_secs_f64() * 1_000_000.0) / (iters as f64)
}

fn bench_transport(msg_size: usize, iters: usize) -> (f64, f64) {
    let init_s =
        decode_hex_32("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1").unwrap();
    let resp_s =
        decode_hex_32("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893").unwrap();
    let init_e =
        decode_hex_32("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a").unwrap();
    let resp_e =
        decode_hex_32("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b").unwrap();

    let payload = vec![0x5Au8; msg_size];
    let mut ct = vec![0u8; msg_size + 16];
    let mut pt = vec![0u8; msg_size + 16];

    // Setup rattle-rt transport pair
    let mut rt_i = HandshakeCore::<ChaChaPolyCipher, Sha256Hash, X25519Dh>::initialize(
        b"Noise_XX_25519_ChaChaPoly_SHA256",
        Pattern::XX,
        Role::Initiator,
        b"",
        HandshakeKeys {
            s_priv: Some(init_s),
            rs_pub: None,
            psk: None,
        },
    )
    .unwrap();
    let mut rt_r = HandshakeCore::<ChaChaPolyCipher, Sha256Hash, X25519Dh>::initialize(
        b"Noise_XX_25519_ChaChaPoly_SHA256",
        Pattern::XX,
        Role::Responder,
        b"",
        HandshakeKeys {
            s_priv: Some(resp_s),
            rs_pub: None,
            psk: None,
        },
    )
    .unwrap();
    let mut hb = vec![0u8; 256];
    let mut ho = vec![0u8; 256];
    let l1 = rt_i.write_message(b"", Some(init_e), &mut hb).unwrap();
    rt_r.read_message(&hb[..l1], &mut ho).unwrap();
    let l2 = rt_r.write_message(b"", Some(resp_e), &mut hb).unwrap();
    rt_i.read_message(&hb[..l2], &mut ho).unwrap();
    let l3 = rt_i.write_message(b"", None, &mut hb).unwrap();
    rt_r.read_message(&hb[..l3], &mut ho).unwrap();
    let mut rt_tx = rt_i.into_transport().unwrap();
    let mut rt_rx = rt_r.into_transport().unwrap();

    let start = Instant::now();
    for _ in 0..iters {
        let l = rt_tx.write_message(&payload, &mut ct).unwrap();
        let rl = rt_rx.read_message(&ct[..l], &mut pt).unwrap();
        assert_eq!(rl, msg_size);
    }
    let rt_mbps = ((msg_size * iters) as f64) / (1024.0 * 1024.0) / start.elapsed().as_secs_f64();

    // Setup snow transport pair
    let params: NoiseParams = "Noise_XX_25519_ChaChaPoly_SHA256".parse().unwrap();
    let mut sn_i = Builder::new(params.clone())
        .local_private_key(&init_s)
        .fixed_ephemeral_key_for_testing_only(&init_e)
        .build_initiator()
        .unwrap();
    let mut sn_r = Builder::new(params)
        .local_private_key(&resp_s)
        .fixed_ephemeral_key_for_testing_only(&resp_e)
        .build_responder()
        .unwrap();
    let l1 = sn_i.write_message(b"", &mut hb).unwrap();
    sn_r.read_message(&hb[..l1], &mut ho).unwrap();
    let l2 = sn_r.write_message(b"", &mut hb).unwrap();
    sn_i.read_message(&hb[..l2], &mut ho).unwrap();
    let l3 = sn_i.write_message(b"", &mut hb).unwrap();
    sn_r.read_message(&hb[..l3], &mut ho).unwrap();
    let mut sn_tx = sn_i.into_transport_mode().unwrap();
    let mut sn_rx = sn_r.into_transport_mode().unwrap();

    let start = Instant::now();
    for _ in 0..iters {
        let l = sn_tx.write_message(&payload, &mut ct).unwrap();
        let rl = sn_rx.read_message(&ct[..l], &mut pt).unwrap();
        assert_eq!(rl, msg_size);
    }
    let sn_mbps = ((msg_size * iters) as f64) / (1024.0 * 1024.0) / start.elapsed().as_secs_f64();

    (rt_mbps, sn_mbps)
}

fn main() {
    let init_s =
        decode_hex_32("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1").unwrap();
    let resp_s =
        decode_hex_32("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893").unwrap();
    let init_e =
        decode_hex_32("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a").unwrap();
    let resp_e =
        decode_hex_32("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b").unwrap();
    let psk =
        decode_hex_32("54ac8239b6b065263d0c9543250209446251903d614d86274943033d082d2043").unwrap();

    let hs_iters = 500;
    println!("=== Handshake Latency (full initiator+responder round-trip, {hs_iters} iters) ===");
    let xx_sha_rt = bench_rattle_handshake::<Sha256Hash>(
        b"Noise_XX_25519_ChaChaPoly_SHA256",
        Pattern::XX,
        init_s,
        resp_s,
        init_e,
        resp_e,
        None,
        hs_iters,
    );
    let xx_sha_sn = bench_snow_handshake(
        "Noise_XX_25519_ChaChaPoly_SHA256",
        init_s,
        resp_s,
        init_e,
        resp_e,
        None,
        hs_iters,
    );
    println!(
        "  XX_25519_ChaChaPoly_SHA256:    rattle-rt = {:7.1} us | snow = {:7.1} us (ratio {:.2}x)",
        xx_sha_rt,
        xx_sha_sn,
        xx_sha_rt / xx_sha_sn
    );

    let xx_b2_rt = bench_rattle_handshake::<Blake2sHash>(
        b"Noise_XX_25519_ChaChaPoly_BLAKE2s",
        Pattern::XX,
        init_s,
        resp_s,
        init_e,
        resp_e,
        None,
        hs_iters,
    );
    let xx_b2_sn = bench_snow_handshake(
        "Noise_XX_25519_ChaChaPoly_BLAKE2s",
        init_s,
        resp_s,
        init_e,
        resp_e,
        None,
        hs_iters,
    );
    println!(
        "  XX_25519_ChaChaPoly_BLAKE2s:   rattle-rt = {:7.1} us | snow = {:7.1} us (ratio {:.2}x)",
        xx_b2_rt,
        xx_b2_sn,
        xx_b2_rt / xx_b2_sn
    );

    let ik_rt = bench_rattle_handshake::<Blake2sHash>(
        b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s",
        Pattern::IKpsk2,
        init_s,
        resp_s,
        init_e,
        resp_e,
        Some(psk),
        hs_iters,
    );
    let ik_sn = bench_snow_handshake(
        "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s",
        init_s,
        resp_s,
        init_e,
        resp_e,
        Some(psk),
        hs_iters,
    );
    println!(
        "  IKpsk2_25519_ChaChaPoly_BLAKE2s: rattle-rt = {:7.1} us | snow = {:7.1} us (ratio {:.2}x)",
        ik_rt,
        ik_sn,
        ik_rt / ik_sn
    );

    println!("\n=== Transport Throughput (encrypt + decrypt round-trip) ===");
    for &(sz, iters) in &[(1024usize, 20_000usize), (16384usize, 4_000usize)] {
        let (rt_mbps, sn_mbps) = bench_transport(sz, iters);
        println!(
            "  {:5} B payload ({:5} msgs): rattle-rt = {:7.1} MB/s | snow = {:7.1} MB/s (ratio {:.2}x)",
            sz,
            iters,
            rt_mbps,
            sn_mbps,
            rt_mbps / sn_mbps
        );
    }
}
