//! Dion transport provider.
//!
//! The provider only obtains TURN credentials from the user's own Dion
//! account and hands them over; the TURN session itself is established by the
//! regular tunnel logic.
//!
//! Two sources are supported:
//!
//! 1. The allocation was prepared before the tunnel started - the login
//!    happened in the app (LaLune on Android) or in the `dion-auth` helper
//!    (desktop) - and was written to a JSON file. The path is taken from
//!    `TOTS_DION_TURN_FILE` and the file uses the shared `assignments` layout.
//! 2. A stored OAuth session (`TOTS_DION_SESSION_FILE`) is used to ask Dion
//!    for a fresh allocation when the tunnel starts.

use crate::providers::{Provider, ProviderBootstrap};
use crate::transport::turn::TurnCredentials;
use crate::{Error, Result};
use async_trait::async_trait;
use dion_session::{DionClient, DionSession};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// Environment variable with the path of the prepared TURN allocation.
const TURN_FILE_ENV: &str = "TOTS_DION_TURN_FILE";

/// Environment variable with the path of the stored OAuth session.
const SESSION_FILE_ENV: &str = "TOTS_DION_SESSION_FILE";

/// Dion hands out credentials that may be shared by a few workers.
const WORKERS_PER_CREDENTIAL: usize = 27;

/// Public relay used when Dion does not provide a STUN server.
const DEFAULT_STUN: &str = "stun:stun.l.google.com:19302";

/// Provider that obtains TURN credentials from a Dion account.
pub struct DionProvider {
    client: DionClient,
}

impl Default for DionProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl DionProvider {
    /// Creates a provider that talks to the public Dion API.
    pub fn new() -> Self {
        Self {
            client: DionClient::new(),
        }
    }

    /// Path of the allocation prepared before the tunnel started.
    fn prepared_turn_file() -> Option<PathBuf> {
        std::env::var_os(TURN_FILE_ENV)
            .map(PathBuf::from)
            .filter(|path| !path.as_os_str().is_empty())
    }

    /// Path of the stored OAuth session.
    fn session_file() -> PathBuf {
        std::env::var_os(SESSION_FILE_ENV)
            .map(PathBuf::from)
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(dion_session::default_session_path)
    }

    /// Reads the allocation that was prepared before the tunnel started.
    fn prepared_credentials(path: &Path) -> Result<Vec<TurnCredentials>> {
        let allocations = dion_session::read_turn_allocations(path)
            .map_err(|error| Error::Provider(format!("Dion: {error}")))?;
        Ok(allocations
            .into_iter()
            .filter(|allocation| !allocation.is_expired())
            .map(|allocation| TurnCredentials {
                urls: allocation.urls,
                username: allocation.username,
                password: allocation.password,
                ca_pem: None,
            })
            .collect())
    }

    /// Asks Dion for an allocation using the stored session.
    async fn allocated_credentials(
        &self,
        peer: &str,
        use_srtp: bool,
    ) -> Result<Vec<TurnCredentials>> {
        let session = dion_session::load_session(&Self::session_file())
            .map_err(|error| Error::Provider(format!("Dion: {error}")))?;
        if !session.is_valid() {
            return Err(Error::Provider("Dion: session expired".into()));
        }
        let allocation = self
            .client
            .allocate_turn(&session, peer, use_srtp)
            .await
            .map_err(|error| Error::Provider(format!("Dion: {error}")))?;
        Ok(vec![TurnCredentials {
            urls: allocation.urls,
            username: allocation.username,
            password: allocation.password,
            ca_pem: None,
        }])
    }
}

#[async_trait]
impl Provider for DionProvider {
    async fn bootstrap(&self, data: &Value) -> Result<ProviderBootstrap> {
        let peer = data
            .get("peer")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let use_srtp = data
            .get("use_srtp")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let turn = match Self::prepared_turn_file() {
            Some(path) => {
                let prepared = Self::prepared_credentials(&path)?;
                if prepared.is_empty() {
                    return Err(Error::Provider("Dion: allocation expired".into()));
                }
                prepared
            }
            None => self.allocated_credentials(&peer, use_srtp).await?,
        };

        Ok(ProviderBootstrap {
            turn,
            stun_urls: vec![DEFAULT_STUN.to_owned()],
            signalling: Value::Null,
            workers_per_credential: WORKERS_PER_CREDENTIAL,
        })
    }
}

/// Kept for the API symmetry with the other providers.
pub fn session_is_valid(session: &DionSession) -> bool {
    session.is_valid()
}
