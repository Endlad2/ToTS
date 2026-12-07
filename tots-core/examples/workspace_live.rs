//! Live check of the `vk-workspace` provider.
//!
//! ```sh
//! TOTS_WORKSPACE_LINK='https://calls.myteam.mail.ru/join/<code>' \
//!   cargo run -p tots-core --example workspace_live
//! ```
//!
//! Prints only non-secret facts: the join result, the TURN endpoint, the
//! credential shape, and whether a real TURN allocation accepts an encrypted
//! ToTS datagram. Passwords, usernames, tokens and invitations are never
//! printed.
//!
//! `TOTS_WORKSPACE_PEER` selects the peer address the relay is asked to permit.
//! It defaults to the ToTS UDP ingress on loopback, which a public relay
//! correctly refuses; set it to the ToTS server's public address to exercise the
//! permission, channel bind and send path.

use std::{net::SocketAddr, time::Instant};
use tots_core::{
    config::{ConnectionConfig, ProviderName},
    crypto::PacketCrypto,
    providers::{make_provider, workspace},
    session::SessionEngine,
    transport::{turn::TurnUdpPath, DatagramPath},
};
use uuid::Uuid;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let link = std::env::var("TOTS_WORKSPACE_LINK")?;
    let data = serde_json::json!({ "call_links": [link] });
    println!(
        "capacity: {} worker slots ({} per credential)",
        workspace::worker_capacity(&data)?,
        workspace::workers_per_credential(&data)?
    );

    let provider = make_provider(&ProviderName::Workspace)?;
    let started = Instant::now();
    let bootstrap = provider.bootstrap(&data).await?;
    println!("join took {:?}", started.elapsed());
    println!("credentials: {}", bootstrap.turn.len());
    for credentials in &bootstrap.turn {
        println!("  urls: {:?}", credentials.urls);
        println!(
            "  username: {} bytes, password: {} bytes, ca_pem: {}",
            credentials.username.len(),
            credentials.password.len(),
            credentials.ca_pem.is_some()
        );
    }

    // The pool is what the client workers use: the second acquire must be a
    // cache hit, not another guest join.
    let pool = workspace::WorkspacePool::default();
    let first = Instant::now();
    let cached = pool.acquire(&data).await?;
    let first_took = first.elapsed();
    let second = Instant::now();
    let again = pool.acquire(&data).await?;
    println!(
        "pool: first acquire {:?}, second acquire {:?}, same credentials: {}",
        first_took,
        second.elapsed(),
        cached.turn.len() == again.turn.len() && cached.turn[0].username == again.turn[0].username
    );

    let peer: SocketAddr = std::env::var("TOTS_WORKSPACE_PEER")
        .unwrap_or_else(|_| "127.0.0.1:7801".into())
        .parse()?;
    println!("peer: {peer}");
    let url_index: usize = std::env::var("TOTS_WORKSPACE_URL_INDEX")
        .unwrap_or_else(|_| "0".into())
        .parse()?;
    let mut credentials = bootstrap.turn[0].clone();
    if let Some(url) = credentials.urls.get(url_index).cloned() {
        credentials.urls = vec![url];
    }
    let started = Instant::now();
    let path = match TurnUdpPath::connect_issued(&credentials, peer).await {
        Ok(path) => path,
        Err(error) => {
            println!("allocation: FAILED: {error}");
            return Ok(());
        }
    };
    println!(
        "allocation: OK on {} in {:?}",
        path.name(),
        started.elapsed()
    );
    println!("route_ips: {:?}", path.route_ips());

    // A real ToTS datagram: encrypt a minimal IPv4 packet exactly like the
    // client dataplane does, then push it through the relay.
    let config = ConnectionConfig {
        version: 1,
        peer: peer.ip().to_string(),
        webrtc_port: 7800,
        turn_port: peer.port(),
        password: "workspace-live-check-password".into(),
        device_id: Uuid::new_v4(),
        provider: ProviderName::Workspace,
        provider_data: serde_json::json!({"vk-workspace": {"call_links": ["https://calls.myteam.mail.ru/join/x"]}}),
        mtu: 1200,
    };
    let crypto = PacketCrypto::derive(&config.password, config.device_id)?;
    let engine = SessionEngine::with_session_and_crypto(config, 1, crypto)?;
    let mut ip = vec![0u8; 40];
    ip[0] = 0x45;
    ip[2] = 0x00;
    ip[3] = 0x28;
    ip[8] = 64;
    ip[9] = 17;
    let (_, frames) = engine.encapsulate_ip(1, &ip)?;
    println!("frames: {}", frames.len());
    match path.send(&frames[0]).await {
        Ok(()) => println!("send: OK (relay accepted an encrypted ToTS datagram)"),
        Err(error) => println!("send: FAILED: {error}"),
    }
    let _ = path.close().await;
    println!("deallocation: sent");

    // Concurrent workers must each get their own allocation through the shared
    // cohort policy, exactly as the client worker pool does.
    let workers: usize = std::env::var("TOTS_WORKSPACE_WORKERS")
        .unwrap_or_else(|_| "3".into())
        .parse()?;
    let rounds: usize = std::env::var("TOTS_WORKSPACE_ROUNDS")
        .unwrap_or_else(|_| "1".into())
        .parse()?;
    for round in 0..rounds {
        let started = Instant::now();
        let mut opened = Vec::new();
        let mut refused = 0usize;
        let mut last_error = String::new();
        for worker in 0..workers {
            match tots_core::providers::turn_workers::connect_worker(&bootstrap, worker, peer).await
            {
                Ok(path) => opened.push(path),
                Err(error) => {
                    refused += 1;
                    last_error = error.to_string();
                }
            }
        }
        println!(
            "round {round}: {}/{} allocations in {:?} ({refused} refused)",
            opened.len(),
            workers,
            started.elapsed()
        );
        if refused > 0 {
            println!("  last refusal: {last_error}");
        }
        let mut relays = std::collections::BTreeSet::new();
        for path in &opened {
            relays.extend(path.route_ips());
        }
        println!("  relay servers: {:?}", relays);
        for path in opened {
            let _ = path.close().await;
        }
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    }
    Ok(())
}
