//! Dion authentication implementation

use reqwest::{Client, ClientBuilder, cookie::Jar};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use thiserror::Error;
use tokio::time::{sleep, Duration};
use url::Url;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum DionAuthError {
    #[error("Network error: {0}")]
    NetworkError(#[from] reqwest::Error),

    #[error("Invalid response: {0}")]
    InvalidResponse(String),

    #[error("Authentication timeout")]
    Timeout,

    #[error("User cancelled authentication")]
    Cancelled,

    #[error("Browser automation error: {0}")]
    BrowserError(String),

    #[error("Invalid authorization code")]
    InvalidCode,
}

/// Dion credentials returned after successful authentication
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DionCredentials {
    pub authorization_id: String,
    pub token: String,
    pub expires_at: i64, // Unix timestamp
    pub user_id: String,
}

/// Dion authentication handler
pub struct DionAuth {
    client: Client,
    base_url: String,
}

impl DionAuth {
    pub fn new() -> Self {
        let cookie_jar = Arc::new(Jar::default());
        let client = ClientBuilder::new()
            .cookie_provider(cookie_jar.clone())
            .timeout(Duration::from_secs(30))
            .build()
            .expect("Failed to create HTTP client");

        Self {
            client,
            base_url: "https://api.dion.ru".to_string(),
        }
    }

    /// Authenticate using Playwright/headless_chrome (desktop)
    #[cfg(feature = "playwright")]
    pub async fn authenticate_desktop(&self) -> Result<DionCredentials, DionAuthError> {
        use headless_chrome::{Browser, LaunchOptions};

        let browser = Browser::new(LaunchOptions::default_builder()
            .headless(true)
            .build())
            .map_err(|e| DionAuthError::BrowserError(e.to_string()))?;

        let tab = browser.new_tab()
            .map_err(|e| DionAuthError::BrowserError(e.to_string()))?;

        // Navigate to Dion auth page
        let auth_url = format!("{}?client=tots&redirect=tots://dion-callback", "https://dion.ru/auth");
        tab.navigate_to(&auth_url)
            .map_err(|e| DionAuthError::BrowserError(e.to_string()))?;

        // Wait for authentication to complete (poll for redirect)
        let start = std::time::Instant::now();
        let timeout = Duration::from_secs(120);

        loop {
            if start.elapsed() > timeout {
                return Err(DionAuthError::Timeout);
            }

            let url = tab.get_url()
                .map_err(|e| DionAuthError::BrowserError(e.to_string()))?;

            if url.starts_with("tots://dion-callback") {
                // Extract authorization code from URL
                let parsed = Url::parse(&url)
                    .map_err(|e| DionAuthError::BrowserError(e.to_string()))?;
                let code = parsed.query_pairs()
                    .find(|(k, _)| k == "code")
                    .map(|(_, v)| v.to_string())
                    .ok_or(DionAuthError::InvalidCode)?;

                // Exchange code for token
                return self.exchange_code(&code).await;
            }

            sleep(Duration::from_millis(500)).await;
        }
    }

    /// Exchange authorization code for access token
    pub async fn exchange_code(&self, code: &str) -> Result<DionCredentials, DionAuthError> {
        #[derive(Serialize)]
        struct CodeExchangeRequest {
            code: String,
            client_id: String,
            redirect_uri: String,
            grant_type: String,
        }

        #[derive(Deserialize)]
        struct TokenResponse {
            access_token: String,
            authorization_id: String,
            expires_in: i64,
            user_id: String,
        }

        let request = CodeExchangeRequest {
            code: code.to_string(),
            client_id: "tots".to_string(),
            redirect_uri: "tots://dion-callback".to_string(),
            grant_type: "authorization_code".to_string(),
        };

        let response = self.client
            .post(&format!("{}/oauth/token", self.base_url))
            .json(&request)
            .send()
            .await?
            .error_for_status()?;

        let token_resp: TokenResponse = response.json().await?;
        let expires_at = chrono::Utc::now().timestamp() + token_resp.expires_in;

        Ok(DionCredentials {
            authorization_id: token_resp.authorization_id,
            token: token_resp.access_token,
            expires_at,
            user_id: token_resp.user_id,
        })
    }

    /// Refresh access token using refresh token (if supported)
    pub async fn refresh_token(&self, _refresh_token: &str) -> Result<DionCredentials, DionAuthError> {
        // Dion may not support refresh tokens; implement if needed
        Err(DionAuthError::InvalidResponse("Refresh not implemented".to_string()))
    }

    /// Validate current token
    pub async fn validate_token(&self, token: &str) -> Result<bool, DionAuthError> {
        let response = self.client
            .get(&format!("{}/user/me", self.base_url))
            .bearer_auth(token)
            .send()
            .await?;

        Ok(response.status().is_success())
    }

    /// Get user info
    pub async fn get_user_info(&self, token: &str) -> Result<DionUserInfo, DionAuthError> {
        #[derive(Deserialize)]
        struct UserResponse {
            id: String,
            email: String,
            name: String,
        }

        let response = self.client
            .get(&format!("{}/user/me", self.base_url))
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?;

        let user: UserResponse = response.json().await?;
        Ok(DionUserInfo {
            id: user.id,
            email: user.email,
            name: user.name,
        })
    }
}

/// User info from Dion
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DionUserInfo {
    pub id: String,
    pub email: String,
    pub name: String,
}

impl Default for DionAuth {
    fn default() -> Self {
        Self::new()
    }
}