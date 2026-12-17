//! Dion session management for obtaining TURN credentials.
//!
//! This crate handles authentication with Dion and retrieval of TURN credentials
//! for use with ToTS and CSQTTR tunnels.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;
use tokio::sync::RwLock;
use uuid::Uuid;

pub mod auth;
pub mod credentials;
pub mod storage;

pub use auth::{DionAuth, DionAuthError};
pub use credentials::{DionCredentials, DionTurnCredentials};
pub use storage::{DionStorage, DionStorageError};

/// Dion API endpoints
const DION_API_BASE: &str = "https://api.dion.ru";
const DION_AUTH_URL: &str = "https://dion.ru/auth";

/// TURN credential quota per allocation (from Dion documentation)
pub const DION_WORKERS_PER_CREDENTIAL: usize = 27;

/// Errors for Dion session operations
#[derive(Debug, Error)]
pub enum DionSessionError {
    #[error("Authentication failed: {0}")]
    AuthError(#[from] DionAuthError),

    #[error("Storage error: {0}")]
    StorageError(#[from] DionStorageError),

    #[error("Credential error: {0}")]
    CredentialError(#[from] credentials::DionCredentialError),

    #[error("Network error: {0}")]
    NetworkError(#[from] reqwest::Error),

    #[error("Invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("Session expired, re-authentication required")]
    SessionExpired,
}

/// Result type for Dion session operations
pub type Result<T> = std::result::Result<T, DionSessionError>;

/// Configuration for Dion provider
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DionConfig {
    /// Dion authorization ID (from saved session)
    pub authorization_id: Option<String>,

    /// Saved authorization token
    pub token: Option<String>,

    /// Token expiration timestamp (Unix seconds)
    pub expires_at: Option<i64>,

    /// Preferred TURN region
    #[serde(default)]
    pub region: Option<String>,

    /// Whether to use SRTP transport
    #[serde(default)]
    pub use_srtp: bool,

    /// Custom TURN server (overrides Dion allocation)
    #[serde(default)]
    pub custom_turn_server: Option<String>,
}

impl Default for DionConfig {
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

/// Main Dion session manager
pub struct DionSession {
    config: RwLock<DionConfig>,
    auth: DionAuth,
    storage: Box<dyn DionStorage>,
}

impl DionSession {
    /// Create a new Dion session manager
    pub async fn new(storage: Box<dyn DionStorage>) -> Result<Self> {
        let auth = DionAuth::new();
        let config = storage.load_config().await.unwrap_or_default();

        Ok(Self {
            config: RwLock::new(config),
            auth,
            storage,
        })
    }

    /// Check if we have a valid session
    pub async fn is_authenticated(&self) -> bool {
        let config = self.config.read().await;
        if let (Some(token), Some(expires_at)) = (&config.token, config.expires_at) {
            !token.is_empty() && expires_at > chrono::Utc::now().timestamp()
        } else {
            false
        }
    }

    /// Get current authorization ID
    pub async fn authorization_id(&self) -> Option<String> {
        self.config.read().await.authorization_id.clone()
    }

    /// Start authentication flow (desktop: Playwright, mobile: WebView)
    #[cfg(feature = "playwright")]
    pub async fn authenticate_desktop(&self) -> Result<DionCredentials> {
        let creds = self.auth.authenticate_desktop().await?;
        self.save_credentials(&creds).await?;
        Ok(creds)
    }

    /// Start authentication flow for mobile (returns URL for WebView)
    pub fn authenticate_mobile_url(&self) -> String {
        format!("{}?client=tots&redirect=tots://dion-callback", DION_AUTH_URL)
    }

    /// Handle mobile callback with authorization code
    pub async fn handle_mobile_callback(&self, code: &str) -> Result<DionCredentials> {
        let creds = self.auth.exchange_code(code).await?;
        self.save_credentials(&creds).await?;
        Ok(creds)
    }

    /// Save credentials to storage
    async fn save_credentials(&self, creds: &DionCredentials) -> Result<()> {
        let mut config = self.config.write().await;
        config.authorization_id = Some(creds.authorization_id.clone());
        config.token = Some(creds.token.clone());
        config.expires_at = Some(creds.expires_at);
        self.storage.save_config(&config).await?;
        Ok(())
    }

    /// Get TURN credentials for the given peer
    pub async fn get_turn_credentials(&self, peer: &str) -> Result<DionTurnCredentials> {
        let config = self.config.read().await;
        let token = config.token.as_ref().ok_or(DionSessionError::SessionExpired)?;
        let auth_id = config.authorization_id.as_ref().ok_or(DionSessionError::SessionExpired)?;

        self.credentials
            .get_turn_credentials(token, auth_id, peer, config.region.as_deref(), config.use_srtp)
            .await
    }

    /// Logout and clear session
    pub async fn logout(&self) -> Result<()> {
        let mut config = self.config.write().await;
        config.authorization_id = None;
        config.token = None;
        config.expires_at = None;
        self.storage.save_config(&config).await?;
        Ok(())
    }

    /// Get current config (for serialization)
    pub async fn get_config(&self) -> DionConfig {
        self.config.read().await.clone()
    }
}

/// ProviderBootstrap compatible with tots-core
#[derive(Clone, Debug)]
pub struct DionBootstrap {
    pub turn: Vec<DionTurnCredentials>,
    pub stun_urls: Vec<String>,
    pub signalling: serde_json::Value,
    pub workers_per_credential: usize,
}

impl Default for DionBootstrap {
    fn default() -> Self {
        Self {
            turn: Vec::new(),
            stun_urls: vec!["stun:stun.l.google.com:19302".to_string()],
            signalling: serde_json::Value::Null,
            workers_per_credential: DION_WORKERS_PER_CREDENTIAL,
        }
    }
}

#[async_trait]
impl tots_core::providers::Provider for DionSession {
    async fn bootstrap(&self, data: &serde_json::Value) -> tots_core::Result<tots_core::providers::ProviderBootstrap> {
        // Parse config from provider_data
        let config: DionConfig = serde_json::from_value(data.clone())
            .map_err(|e| tots_core::Error::Provider(format!("Invalid Dion config: {}", e)))?;

        // Update our config
        {
            let mut our_config = self.config.write().await;
            *our_config = config;
        }

        // Get TURN credentials
        let peer = data.get("peer").and_then(|v| v.as_str()).unwrap_or("");
        let creds = self.get_turn_credentials(peer).await
            .map_err(|e| tots_core::Error::Provider(format!("Failed to get TURN credentials: {}", e)))?;

        Ok(tots_core::providers::ProviderBootstrap {
            turn: vec![creds.into()],
            stun_urls: vec!["stun:stun.l.google.com:19302".to_string()],
            signalling: serde_json::Value::Null,
            workers_per_credential: DION_WORKERS_PER_CREDENTIAL,
        })
    }
}