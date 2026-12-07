//! Opt-in wire test against a separately started, loopback-only coturn.
use serde_json::Value;
use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::UdpSocket, sync::Semaphore, task::JoinSet, time::timeout};
use tots_core::{
    config::{ConnectionConfig, ProviderName},
    crypto::PacketCrypto,
    protocol::peek_meta,
    providers::{mine_turns, make_provider},
    session::{DecodedPacket, SessionEngine},
    transport::{probe, rtp, DatagramPath},
};
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a loopback-only coturn and MINE_TURNS_LOCAL_CONFIG"]
async fn encrypted_sessions_exchange_packets_over_real_dtls_allocations() -> anyhow::Result<()> {
    let path = std::env::var("MINE_TURNS_LOCAL_CONFIG")?;
    let data: Value = serde_json::from_slice(&std::fs::read(path)?)?;
    let n: usize = std::env::var("MINE_TURNS_LOCAL_WORKERS")
        .unwrap_or_else(|_| "27".into()).parse()?;
    assert!((1..=50).contains(&n));
    let bootstrap = make_provider(&ProviderName::MineTurns)?.bootstrap(&data).await?;
    assert!(n <= mine_turns::worker_capacity(&data)?);
    assert!(bootstrap.turn.iter().all(|c| c.urls[0].starts_with("turns:127.0.0.1:")));
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let address: SocketAddr = socket.local_addr()?;
    let config = ConnectionConfig {
        version: 1, peer: "127.0.0.1".into(), webrtc_port: 7800,
        turn_port: address.port(), password: "local-fixture-toTs-only".into(),
        device_id: Uuid::new_v4(), provider: ProviderName::MineTurns,
        provider_data: serde_json::json!({"mine-turns":data}), mtu: 1200,
    };
    let crypto = PacketCrypto::derive(&config.password, config.device_id)?;
    let mut peers = HashMap::new();
    let mut clients = Vec::new();
    for index in 0..n {
        let session = index as u64 + 1;
        peers.insert(session, SessionEngine::with_session_and_crypto(config.clone(), session, crypto.clone())?);
        clients.push(SessionEngine::with_session_and_crypto(config.clone(), session, crypto.clone())?);
    }
    let echo = tokio::spawn(async move {
        let mut buf = [0; 2048];
        loop {
            let (n, src) = socket.recv_from(&mut buf).await?;
            let packet = rtp::decode(&buf[..n]).unwrap_or(&buf[..n]);
            let Ok(meta) = peek_meta(packet) else { continue };
            let Some(peer) = peers.get(&meta.session_id) else { continue };
            match peer.decapsulate(packet)? {
                Some(DecodedPacket::Probe { token, sent_micros }) => {
                    socket.send_to(&peer.make_probe_ack(token, sent_micros)?, src).await?;
                }
                Some(DecodedPacket::Ip { assoc_id, bytes, .. }) => {
                    for packet in peer.encapsulate_ip(assoc_id, &bytes)?.1 {
                        socket.send_to(&packet, src).await?;
                    }
                }
                _ => {}
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    });
    let config = Arc::new(data);
    let bootstrap = Arc::new(bootstrap);
    let limit = Arc::new(Semaphore::new(7));
    let mut startup = JoinSet::new();
    for (index, engine) in clients.into_iter().enumerate() {
        let (config, bootstrap, limit) = (config.clone(), bootstrap.clone(), limit.clone());
        startup.spawn(async move {
            let _slot = limit.acquire().await?;
            let path: Arc<dyn DatagramPath> = Arc::new(
                mine_turns::connect_worker(&bootstrap, &config, index, address).await?
            );
            probe::probe(&engine, path.clone(), Duration::from_secs(8)).await?;
            Ok::<_, anyhow::Error>((index, engine, path))
        });
    }
    let run = async {
        let mut ready = Vec::new();
        while let Some(item) = startup.join_next().await {
            ready.push(item??);
        }
        assert_eq!(ready.len(), n);
        let mut transfers = JoinSet::new();
        for (index, engine, path) in ready {
            transfers.spawn(async move {
                // Force the large-packet fragmentation and reassembly path.
                let payload = vec![index as u8; 1200];
                for frame in engine.encapsulate_ip(1, &payload)?.1 {
                    path.send(&frame).await?;
                }
                let mut buf = [0; 2048];
                timeout(Duration::from_secs(6), async {
                    loop {
                        let n = path.recv(&mut buf).await?;
                        if let Some(DecodedPacket::Ip { bytes, .. }) = engine.decapsulate(&buf[..n])? {
                            assert_eq!(bytes, payload);
                            break;
                        }
                    }
                    Ok::<_, anyhow::Error>(())
                }).await??;
                path.close().await?;
                Ok::<_, anyhow::Error>(())
            });
        }
        while let Some(item) = transfers.join_next().await {
            item??;
        }
        Ok::<_, anyhow::Error>(())
    };
    let result = timeout(Duration::from_secs(60), run).await;
    echo.abort();
    result??;
    println!("{n} distinct DTLS allocations exchanged authenticated ToTS probes and 1200-byte payloads");
    Ok(())
}
