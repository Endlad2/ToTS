//! Configuration adapter and worker-to-allocation policy for our own TURN.
use super::{Provider, ProviderBootstrap};
use crate::{
    transport::turn::{TurnCredentials, TurnUdpPath},
    Error, Result,
};
use async_trait::async_trait;
use serde_json::Value;
use std::net::SocketAddr;

pub const WORKERS_PER_CREDENTIAL: usize = 27;

pub struct MineTurnsProvider;

pub fn worker_capacity(data: &Value) -> Result<usize> {
    Ok(read_config(data)?.credentials.len() * WORKERS_PER_CREDENTIAL)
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
                })
                .collect(),
            ..ProviderBootstrap::default()
        })
    }
}

/// Keep an immutable slot-to-credential map across retries. A retry never
/// consumes capacity reserved for another credential or opens a parallel
/// candidate allocation for this worker.
fn credential_for_worker(bootstrap: &ProviderBootstrap, worker: usize) -> Result<&TurnCredentials> {
    bootstrap
        .turn
        .get(worker / WORKERS_PER_CREDENTIAL)
        .ok_or_else(|| Error::Config("mine-turns worker exceeds provisioned TURN capacity".into()))
}

pub async fn connect_worker(
    bootstrap: &ProviderBootstrap,
    data: &Value,
    worker: usize,
    peer: SocketAddr,
) -> Result<TurnUdpPath> {
    let credentials = credential_for_worker(bootstrap, worker)?;
    // The provider bootstrap validates the complete record before this point.
    let ca = data.get("ca_pem").and_then(Value::as_str);
    TurnUdpPath::connect_dtls(credentials, peer, ca).await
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
        let b = MineTurnsProvider.bootstrap(&data).await.unwrap();
        for index in 0..27 {
            assert_eq!(credential_for_worker(&b, index).unwrap().username, "slot-1");
        }
        for index in 27..54 {
            assert_eq!(credential_for_worker(&b, index).unwrap().username, "slot-2");
        }
        assert!(credential_for_worker(&b, 54).is_err());
    }
}
