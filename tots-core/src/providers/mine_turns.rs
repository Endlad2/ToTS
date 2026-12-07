//! Configuration adapter for an operator-hosted TURN relay.
//!
//! The credential source is the only thing this module owns: the worker layout
//! (one allocation per worker, one credential cohort per relay quota) and the
//! transport selection are shared with provider-issued assignments in
//! [`super::turn_workers`].

use super::{turn_workers, Provider, ProviderBootstrap};
use crate::{
    transport::turn::{TurnCredentials, TurnUdpPath},
    Error, Result,
};
use async_trait::async_trait;
use serde_json::Value;
use std::net::SocketAddr;

/// Workers that may share one configured credential.
pub use super::turn_workers::WORKERS_PER_CREDENTIAL;

pub struct MineTurnsProvider;

pub fn worker_capacity(data: &Value) -> Result<usize> {
    Ok(turn_workers::capacity(
        read_config(data)?.credentials.len(),
        WORKERS_PER_CREDENTIAL,
    ))
}

fn read_config(data: &Value) -> Result<::mine_turns::Config> {
    ::mine_turns::Config::from_value(data)
        .map_err(|error| Error::Config(format!("provider_data.mine-turns: {error}")))
}

#[async_trait]
impl Provider for MineTurnsProvider {
    async fn bootstrap(&self, data: &Value) -> Result<ProviderBootstrap> {
        let config = read_config(data)?;
        Ok(ProviderBootstrap {
            turn: config
                .credentials
                .into_iter()
                .map(|credentials| TurnCredentials {
                    urls: vec![credentials.url],
                    username: credentials.username,
                    password: credentials.password,
                    ca_pem: config.ca_pem.clone(),
                })
                .collect(),
            ..ProviderBootstrap::default()
        })
    }
}

/// Open this worker's own allocation on the configured relay.
pub async fn connect_worker(
    bootstrap: &ProviderBootstrap,
    worker: usize,
    peer: SocketAddr,
) -> Result<TurnUdpPath> {
    turn_workers::connect_worker(bootstrap, worker, peer).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> Value {
        json!({
            "credentials": [
                {"url": "turns:one.example.org:5349?transport=udp", "username": "slot-1", "password": "dummy-only-1"},
                {"url": "turns:two.example.org:5349?transport=udp", "username": "slot-2", "password": "dummy-only-2"}
            ]
        })
    }

    #[tokio::test]
    async fn two_credentials_cover_exactly_two_cohorts() {
        let data = fixture();
        assert_eq!(worker_capacity(&data).unwrap(), 54);
        let bootstrap = MineTurnsProvider.bootstrap(&data).await.unwrap();
        assert_eq!(turn_workers::capacity_of(&bootstrap), 54);
        assert_eq!(bootstrap.turn[0].username, "slot-1");
        assert_eq!(bootstrap.turn[1].username, "slot-2");
        assert!(bootstrap
            .turn
            .iter()
            .all(|credentials| credentials.ca_pem.is_none()));
    }
}
