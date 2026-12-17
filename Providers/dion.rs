//! Dion provider for ToTS

use crate::{config::ProviderName, Error, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tots_core::providers::{Provider, ProviderBootstrap};
use tots_core::transport::turn::TurnCredentials;

/// Dion provider configuration
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DionProviderConfig {
    pub authorization_id: Option<String>,
    pub token: Option<String>,
    pub expires_at: Option<i64>,
    pub region: Option<String>,
    pub use_srtp: bool,
    pub custom_turn_server: Option<String>,
}

impl Default for DionProviderConfig {
    fn default() -> Self {
        Self {
            authorization_id: None,
            token: None,
            expires_at: None,
            region: None,
            use_srtp: false,
            custom_turn_server: None,
        }
    }
}

/// Dion TURN credentials response
#[derive(Clone, Debug, Serialize, Deserialize)]
struct DionTurnResponse {
    turn_servers: Vec<DionTurnServer>,
    quota_key: Option<String>,
    refresh_after: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DionTurnServer {
    address: String,
    addresses: Option<Vec<String>>,
    username: String,
    password: String,
    region: Option<String>,
    transport: Option<String>,
}

/// Dion provider
pub struct DionProvider {
    http_client: reqwest::Client,
    base_url: String,
}

impl DionProvider {
    pub fn new() -> Self {
        Self {
            http_client: reqwest::Client::new(),
            base_url: "https://api.dion.ru".to_string(),
        }
    }

    async fn get_turn_credentials(
        &self,
        token: &str,
        authorization_id: &str,
        peer: &str,
        region: Option<&str>,
        use_srtp: bool,
    ) -> Result<TurnCredentials> {
        #[derive(Serialize)]
        struct TurnRequest {
            authorization_id: String,
            peer: String,
            region: Option<String>,
            use_srtp: bool,
        }

        let request = TurnRequest {
            authorization_id: authorization_id.to_string(),
            peer: peer.to_string(),
            region: region.map(|s| s.to_string()),
            use_srtp,
        };

        let response = self.http_client
            .post(&format!("{}/v1/turn/allocate", self.base_url))
            .bearer_auth(token)
            .json(&request)
            .send()
            .await
            .map_err(Error::Provider)?;

        if response.status() == 401 {
            return Err(Error::Provider("Dion authentication expired".into()));
        }
        if response.status() == 429 {
            return Err(Error::Provider("Dion quota exceeded".into()));
        }

        let response = response.error_for_status().map_err(Error::Provider)?;
        let turn_resp: DionTurnResponse = response.json().await.map_err(Error::Provider)?;

        if turn_resp.turn_servers.is_empty() {
            return Err(Error::Provider("No TURN servers available from Dion".into()));
        }

        let server = &turn_resp.turn_servers[0];
        let transport = server.transport.as_deref().unwrap_or("udp");

        let mut urls = Vec::new();
        for addr in server.addresses.as_ref().unwrap_or(&vec![server.address.clone()]) {
            let scheme = match transport {
                "tcp" => "turns",
                "tls" => "turns",
                _ => "turn",
            };
            urls.push(format!("{}://{}", scheme, addr));
        }

        Ok(TurnCredentials {
            urls,
            username: server.username.clone(),
            password: server.password.clone(),
        })
    }
}

impl Default for DionProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Provider for DionProvider {
    async fn bootstrap(&self, data: &Value) -> Result<ProviderBootstrap> {
        let config: DionProviderConfig = serde_json::from_value(data.clone())
            .map_err(|e| Error::Provider(format!("Invalid Dion config: {}", e)))?;

        let token = config.token.ok_or_else(|| Error::Provider("Dion: not authenticated".into()))?;
        let auth_id = config.authorization_id.ok_or_else(|| Error::Provider("Dion: no authorization ID".into()))?;
        let peer = data.get("peer").and_then(|v| v.as_str()).unwrap_or("");

        let creds = self.get_turn_credentials(
            &token,
            &auth_id,
            peer,
            config.region.as_deref(),
            config.use_srtp,
        ).await?;

        Ok(ProviderBootstrap {
            turn: vec![creds],
            stun_urls: vec!["stun:stun.l.google.com:19302".to_string()],
            signalling: Value::Null,
            workers_per_credential: 27,
        })
    }

    async fn cleanup(&self, _data: &Value, _bootstrap: &ProviderBootstrap) -> Result<()> {
        Ok(())
    }
}