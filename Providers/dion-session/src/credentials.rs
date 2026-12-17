//! Dion TURN credentials management

use reqwest::Client;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DionCredentialError {
    #[error("Network error: {0}")]
    NetworkError(#[from] reqwest::Error),

    #[error("Invalid response: {0}")]
    InvalidResponse(String),

    #[error("No TURN servers available")]
    NoTurnServers,

    #[error("Authentication required")]
    AuthRequired,

    #[error("Quota exceeded")]
    QuotaExceeded,
}

/// TURN credentials from Dion
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DionTurnCredentials {
    pub address: String,
    pub addresses: Vec<String>,
    pub username: String,
    pub password: String,
    pub quota_key: Option<String>,
    pub refresh_after: Option<i64>,
    pub region: Option<String>,
    pub transport: TurnTransport,
}

/// TURN transport protocol
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TurnTransport {
    Udp,
    Tcp,
    Tls,
}

impl Default for TurnTransport {
    fn default() -> Self {
        TurnTransport::Udp
    }
}

impl DionTurnCredentials {
    /// Convert to tots_core TURN credentials
    pub fn to_tots_credentials(&self) -> tots_core::transport::turn::TurnCredentials {
        tots_core::transport::turn::TurnCredentials {
            urls: self.urls(),
            username: self.username.clone(),
            password: self.password.clone(),
        }
    }

    /// Get all TURN URLs
    pub fn urls(&self) -> Vec<String> {
        let mut urls = Vec::new();
        for addr in &self.addresses {
            let scheme = match self.transport {
                TurnTransport::Udp => "turn",
                TurnTransport::Tcp => "turns",
                TurnTransport::Tls => "turns",
            };
            urls.push(format!("{}://{}", scheme, addr));
        }
        let primary_url = format!("{}://{}",
            match self.transport {
                TurnTransport::Udp => "turn",
                TurnTransport::Tcp => "turns",
                TurnTransport::Tls => "turns",
            },
            self.address
        );
        if !urls.contains(&primary_url) {
            urls.insert(0, primary_url);
        }
        urls
    }

    /// Check if credentials are expired or near expiry
    pub fn is_expired(&self) -> bool {
        if let Some(refresh_after) = self.refresh_after {
            chrono::Utc::now().timestamp() >= refresh_after
        } else {
            false
        }
    }

    /// Check if credentials need refresh soon (within 5 minutes)
    pub fn needs_refresh_soon(&self) -> bool {
        if let Some(refresh_after) = self.refresh_after {
            chrono::Utc::now().timestamp() >= refresh_after - 300
        } else {
            false
        }
    }
}

/// Client for fetching TURN credentials from Dion
pub struct DionCredentialsClient {
    client: Client,
    base_url: String,
}

impl DionCredentialsClient {
    pub fn new() -> Self {
        Self {
            client: Client::new(),
            base_url: "https://api.dion.ru".to_string(),
        }
    }

    /// Get TURN credentials for a peer
    pub async fn get_turn_credentials(
        &self,
        token: &str,
        authorization_id: &str,
        peer: &str,
        region: Option<&str>,
        use_srtp: bool,
    ) -> Result<DionTurnCredentials, DionCredentialError> {
        #[derive(Serialize)]
        struct TurnRequest {
            authorization_id: String,
            peer: String,
            region: Option<String>,
            use_srtp: bool,
        }

        #[derive(Deserialize)]
        struct TurnResponse {
            turn_servers: Vec<TurnServer>,
            quota_key: Option<String>,
            refresh_after: Option<i64>,
        }

        #[derive(Deserialize)]
        struct TurnServer {
            address: String,
            addresses: Option<Vec<String>>,
            username: String,
            password: String,
            region: Option<String>,
            transport: Option<String>,
        }

        let request = TurnRequest {
            authorization_id: authorization_id.to_string(),
            peer: peer.to_string(),
            region: region.map(|s| s.to_string()),
            use_srtp,
        };

        let response = self.client
            .post(&format!("{}/v1/turn/allocate", self.base_url))
            .bearer_auth(token)
            .json(&request)
            .send()
            .await?;

        if response.status() == 401 {
            return Err(DionCredentialError::AuthRequired);
        }
        if response.status() == 429 {
            return Err(DionCredentialError::QuotaExceeded);
        }

        let response = response.error_for_status()?;
        let turn_resp: TurnResponse = response.json().await?;

        if turn_resp.turn_servers.is_empty() {
            return Err(DionCredentialError::NoTurnServers);
        }

        let server = &turn_resp.turn_servers[0];
        let transport = server.transport.as_deref().unwrap_or("udp").parse().unwrap_or(TurnTransport::Udp);

        Ok(DionTurnCredentials {
            address: server.address.clone(),
            addresses: server.addresses.clone().unwrap_or_else(|| vec![server.address.clone()]),
            username: server.username.clone(),
            password: server.password.clone(),
            quota_key: turn_resp.quota_key,
            refresh_after: turn_resp.refresh_after,
            region: server.region.clone(),
            transport,
        })
    }

    /// Release TURN allocation (cleanup)
    pub async fn release_turn(
        &self,
        token: &str,
        authorization_id: &str,
        quota_key: &str,
    ) -> Result<(), DionCredentialError> {
        #[derive(Serialize)]
        struct ReleaseRequest {
            authorization_id: String,
            quota_key: String,
        }

        let request = ReleaseRequest {
            authorization_id: authorization_id.to_string(),
            quota_key: quota_key.to_string(),
        };

        self.client
            .post(&format!("{}/v1/turn/release", self.base_url))
            .bearer_auth(token)
            .json(&request)
            .send()
            .await?
            .error_for_status()?;

        Ok(())
    }
}

impl Default for DionCredentialsClient {
    fn default() -> Self {
        Self::new()
    }
}

/// Transport trait implementation for Dion TURN
impl From<DionTurnCredentials> for tots_core::transport::turn::TurnCredentials {
    fn from(creds: DionTurnCredentials) -> Self {
        creds.to_tots_credentials()
    }
}