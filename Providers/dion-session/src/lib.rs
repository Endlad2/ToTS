//! Dion session and TURN credential client.
//!
//! The crate only talks to Dion: it signs in (or refreshes a stored session)
//! and asks the API for a TURN allocation. Everything that happens with the
//! allocation afterwards - the actual TURN session - stays in the tunnel
//! core, this crate only hands the credentials over.
//!
//! Two ways to obtain the credentials are supported:
//!
//! * The allocation is prepared before the tunnel starts (the login happens in
//!   the app or in the `dion-auth` helper) and is written to a JSON file with
//!   the shared `assignments` layout. [`read_turn_allocations`] parses it.
//! * The core keeps a session obtained from the OAuth code exchange and asks
//!   Dion for a fresh allocation itself through [`DionClient::allocate_turn`].

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Base URL of the Dion API.
pub const DION_API_BASE: &str = "https://api.dion.ru";

/// One TURN allocation handed out by Dion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DionTurnCredentials {
    /// Relay user name.
    pub username: String,
    /// Relay password.
    pub password: String,
    /// Relay URLs (`turn:host:port`).
    pub urls: Vec<String>,
    /// Unix timestamp (seconds) after which the allocation is stale.
    #[serde(default)]
    pub expires_at: i64,
    /// Optional quota key used to release the allocation.
    #[serde(default)]
    pub quota_key: Option<String>,
}

impl DionTurnCredentials {
    /// True when the allocation is expired.
    pub fn is_expired(&self) -> bool {
        self.expires_at > 0 && self.expires_at <= now_seconds()
    }
}

/// The OAuth session issued to the client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DionSession {
    /// Authorization id of the account.
    pub authorization_id: String,
    /// Access token.
    pub token: String,
    /// Unix timestamp (seconds) when the token expires.
    #[serde(default)]
    pub expires_at: i64,
    /// Account id, only informational.
    #[serde(default)]
    pub user_id: String,
}

impl DionSession {
    /// True when the stored session can still be used.
    pub fn is_valid(&self) -> bool {
        !self.authorization_id.is_empty()
            && !self.token.is_empty()
            && (self.expires_at <= 0 || self.expires_at > now_seconds())
    }
}

/// Errors of the Dion client.
#[derive(Debug, Error)]
pub enum DionError {
    /// Network failure.
    #[error("Dion network error: {0}")]
    Network(#[from] reqwest::Error),
    /// The file with the allocation could not be read or parsed.
    #[error("Dion file error: {0}")]
    Io(String),
    /// Dion answered with an error document.
    #[error("Dion API error: {0}")]
    Api(String),
    /// The answer did not contain the expected fields.
    #[error("Dion answer is incomplete: {0}")]
    Invalid(String),
}

/// Current Unix timestamp in seconds.
pub fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs() as i64)
        .unwrap_or_default()
}

/// Client for the Dion API.
#[derive(Clone, Debug)]
pub struct DionClient {
    http: reqwest::Client,
    base_url: String,
}

impl Default for DionClient {
    fn default() -> Self {
        Self::new()
    }
}

impl DionClient {
    /// Creates a client for the public Dion API.
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .unwrap_or_default();
        Self {
            http,
            base_url: DION_API_BASE.to_owned(),
        }
    }

    /// Overrides the API base URL (used by tests).
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    /// Exchanges an OAuth authorization code for a session.
    pub async fn exchange_code(
        &self,
        client_id: &str,
        redirect_uri: &str,
        code: &str,
    ) -> Result<DionSession, DionError> {
        #[derive(Serialize)]
        struct Request<'a> {
            grant_type: &'a str,
            code: &'a str,
            client_id: &'a str,
            redirect_uri: &'a str,
        }
        #[derive(Deserialize)]
        struct Answer {
            access_token: String,
            authorization_id: String,
            #[serde(default)]
            expires_in: i64,
            #[serde(default)]
            user_id: String,
        }

        let answer: Answer = self
            .post_json(
                "/oauth/token",
                &Request {
                    grant_type: "authorization_code",
                    code,
                    client_id,
                    redirect_uri,
                },
                None,
            )
            .await?;
        if answer.access_token.is_empty() || answer.authorization_id.is_empty() {
            return Err(DionError::Invalid("no access token".into()));
        }
        Ok(DionSession {
            authorization_id: answer.authorization_id,
            token: answer.access_token,
            expires_at: now_seconds() + answer.expires_in,
            user_id: answer.user_id,
        })
    }

    /// Asks Dion for a TURN allocation bound to the session.
    pub async fn allocate_turn(
        &self,
        session: &DionSession,
        peer: &str,
        use_srtp: bool,
    ) -> Result<DionTurnCredentials, DionError> {
        #[derive(Serialize)]
        struct Request<'a> {
            authorization_id: &'a str,
            peer: &'a str,
            use_srtp: bool,
        }
        #[derive(Deserialize)]
        struct Answer {
            #[serde(default)]
            turn_servers: Vec<Server>,
            #[serde(default)]
            quota_key: Option<String>,
            #[serde(default)]
            refresh_after: i64,
        }
        #[derive(Deserialize)]
        struct Server {
            #[serde(default)]
            address: String,
            #[serde(default)]
            addresses: Vec<String>,
            #[serde(default)]
            username: String,
            #[serde(default)]
            password: String,
        }

        let answer: Answer = self
            .post_json(
                "/v1/turn/allocate",
                &Request {
                    authorization_id: &session.authorization_id,
                    peer,
                    use_srtp,
                },
                Some(&session.token),
            )
            .await?;
        let server = answer
            .turn_servers
            .into_iter()
            .next()
            .ok_or_else(|| DionError::Invalid("no TURN relay".into()))?;
        if server.username.is_empty() || server.password.is_empty() {
            return Err(DionError::Invalid("TURN relay without credentials".into()));
        }
        let mut urls = Vec::new();
        let primary = std::iter::once(server.address.as_str());
        for address in server.addresses.iter().map(String::as_str).chain(primary) {
            if address.is_empty() {
                continue;
            }
            let url = format!("turn:{address}");
            if !urls.contains(&url) {
                urls.push(url);
            }
        }
        if urls.is_empty() {
            return Err(DionError::Invalid("TURN relay without address".into()));
        }
        Ok(DionTurnCredentials {
            username: server.username,
            password: server.password,
            urls,
            expires_at: if answer.refresh_after > 0 {
                answer.refresh_after
            } else {
                now_seconds() + 600
            },
            quota_key: answer.quota_key,
        })
    }

    async fn post_json<T: serde::Serialize, R: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &T,
        token: Option<&str>,
    ) -> Result<R, DionError> {
        let mut request = self
            .http
            .post(format!("{}{}", self.base_url, path))
            .json(body);
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await?;
        let status = response.status();
        let text = response.text().await?;
        if !status.is_success() {
            let message = serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|value| {
                    value
                        .get("error_description")
                        .or_else(|| value.get("error"))
                        .and_then(|value| value.as_str())
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| format!("HTTP {status}"));
            return Err(DionError::Api(message));
        }
        serde_json::from_str(&text).map_err(|error| DionError::Invalid(error.to_string()))
    }
}

/// Reads the allocation prepared before the tunnel started.
///
/// The file uses the shared `assignments` layout, the same one the MAX bridge
/// writes, so both providers can share the reader.
pub fn read_turn_allocations(path: &Path) -> Result<Vec<DionTurnCredentials>, DionError> {
    let content = std::fs::read_to_string(path)
        .map_err(|error| DionError::Io(format!("{}: {error}", path.display())))?;
    let value: serde_json::Value =
        serde_json::from_str(&content).map_err(|error| DionError::Io(error.to_string()))?;
    let assignments = value
        .get("assignments")
        .and_then(serde_json::Value::as_array)
        .filter(|entries| !entries.is_empty())
        .map(Vec::as_slice);
    let root = std::slice::from_ref(&value);
    let entries = assignments.unwrap_or(root);
    if entries.is_empty() {
        return Err(DionError::Io("no assignments".into()));
    }
    let mut out = Vec::new();
    for entry in entries {
        let username = entry
            .get("username")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let password = entry
            .get("password")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let urls: Vec<String> = entry
            .get("urls")
            .and_then(serde_json::Value::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        if username.is_empty() || password.is_empty() || urls.is_empty() {
            continue;
        }
        out.push(DionTurnCredentials {
            username: username.to_owned(),
            password: password.to_owned(),
            urls,
            expires_at: entry
                .get("expires_at")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or_default(),
            quota_key: entry
                .get("quota_key")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
        });
    }
    if out.is_empty() {
        return Err(DionError::Io("no usable assignments".into()));
    }
    Ok(out)
}

/// Writes the allocation in the shared `assignments` layout.
pub fn write_turn_allocations(
    path: &Path,
    allocations: &[DionTurnCredentials],
) -> Result<(), DionError> {
    let entries: Vec<serde_json::Value> = allocations
        .iter()
        .map(|allocation| {
            serde_json::json!({
                "username": allocation.username,
                "password": allocation.password,
                "urls": allocation.urls,
                "expires_at": allocation.expires_at,
            })
        })
        .collect();
    let mut document = serde_json::Map::new();
    if let Some(first) = allocations.first() {
        document.insert("username".into(), serde_json::Value::String(first.username.clone()));
        document.insert("password".into(), serde_json::Value::String(first.password.clone()));
        document.insert("urls".into(), serde_json::json!(first.urls));
        document.insert("expires_at".into(), serde_json::Value::from(first.expires_at));
    }
    document.insert("assignments".into(), serde_json::Value::Array(entries));
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| DionError::Io(error.to_string()))?;
    }
    std::fs::write(path, serde_json::to_vec_pretty(&document).unwrap_or_default())
        .map_err(|error| DionError::Io(error.to_string()))
}

/// Loads a stored session from disk.
pub fn load_session(path: &Path) -> Result<DionSession, DionError> {
    let content = std::fs::read_to_string(path)
        .map_err(|error| DionError::Io(format!("{}: {error}", path.display())))?;
    serde_json::from_str(&content).map_err(|error| DionError::Io(error.to_string()))
}

/// Stores a session on disk.
pub fn save_session(path: &Path, session: &DionSession) -> Result<(), DionError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| DionError::Io(error.to_string()))?;
    }
    let data = serde_json::to_vec_pretty(session).map_err(|error| DionError::Io(error.to_string()))?;
    std::fs::write(path, data).map_err(|error| DionError::Io(error.to_string()))
}

/// Default location of the stored session.
pub fn default_session_path() -> PathBuf {
    std::env::var_os("TOTS_DION_SESSION_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("dion-session.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_shared_assignment_layout() {
        let dir = std::env::temp_dir().join(format!("dion-session-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("dion-turn.json");
        std::fs::write(
            &path,
            r#"{"assignments":[{"username":"u","password":"p","urls":["turn:1.2.3.4:3478"],"expires_at":42}]}"#,
        )
        .unwrap();
        let allocations = read_turn_allocations(&path).unwrap();
        assert_eq!(allocations.len(), 1);
        assert_eq!(allocations[0].username, "u");
        assert_eq!(allocations[0].urls, vec!["turn:1.2.3.4:3478".to_string()]);
        assert_eq!(allocations[0].expires_at, 42);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn round_trips_allocations() {
        let dir = std::env::temp_dir().join(format!("dion-session-write-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("dion-turn.json");
        let allocation = DionTurnCredentials {
            username: "user".into(),
            password: "secret".into(),
            urls: vec!["turn:relay.example:3478".into()],
            expires_at: now_seconds() + 60,
            quota_key: None,
        };
        write_turn_allocations(&path, std::slice::from_ref(&allocation)).unwrap();
        let parsed = read_turn_allocations(&path).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].username, "user");
        assert!(!parsed[0].is_expired());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
