pub mod realtime;

use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::{Method, StatusCode, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};

const ORIGIN: &str = "https://chat.wb.ru";
const MAX_SESSION_SIZE: usize = 32 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid WB Chat session")]
    InvalidSession,
    #[error("invalid WB Chat user or call identifier")]
    InvalidIdentifier,
    #[error("WB Chat request failed")]
    Transport,
    #[error("WB Chat returned HTTP {0}")]
    Http(StatusCode),
    #[error("WB Chat realtime returned code {0}")]
    Realtime(u32),
    #[error("invalid WB Chat response")]
    InvalidResponse,
}

#[derive(Deserialize)]
struct Session {
    version: u8,
    user_id: String,
    access_token: String,
    validation_key: Option<String>,
}

impl Session {
    fn decode(encoded: &str) -> Result<Self, Error> {
        if encoded.len() > MAX_SESSION_SIZE * 2 {
            return Err(Error::InvalidSession);
        }
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|_| Error::InvalidSession)?;
        Self::from_bytes(&bytes)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_SESSION_SIZE {
            return Err(Error::InvalidSession);
        }
        let session: Self = serde_json::from_slice(bytes).map_err(|_| Error::InvalidSession)?;
        if session.version != 1
            || !valid_id(&session.user_id)
            || session.access_token.is_empty()
            || !session
                .access_token
                .bytes()
                .all(|byte| byte.is_ascii_graphic())
            || session.validation_key.as_ref().is_some_and(|key| {
                key.is_empty() || !key.bytes().all(|byte| byte.is_ascii_graphic())
            })
        {
            return Err(Error::InvalidSession);
        }
        Ok(session)
    }
}

/// Encode the complete session file produced by the login client.
pub fn session_base64(file_bytes: &[u8]) -> Result<String, Error> {
    Session::from_bytes(file_bytes)?;
    Ok(STANDARD.encode(file_bytes))
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte))
}

#[derive(Clone, Copy, Serialize)]
pub enum CallType {
    #[serde(rename = "CALL_TYPE_AUDIO")]
    Audio,
    #[serde(rename = "CALL_TYPE_VIDEO")]
    Video,
}

/// WB versions are protocol strings. An accept/end must use the current
/// version from the incoming event or most recent call state.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallState {
    pub call_id: String,
    pub version: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallConnection {
    pub call_id: String,
    pub channel: String,
    pub connection_token: Option<String>,
    pub ws_url: Option<String>,
    pub rtc_config: RtcConfig,
    pub version: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RtcConfig {
    #[serde(default)]
    pub ice_servers: Vec<IceServer>,
}

#[derive(Clone, Deserialize)]
pub struct IceServer {
    pub urls: Vec<String>,
    pub username: Option<String>,
    pub credential: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivacySettings {
    #[serde(default)]
    pub phone_visibility: AudiencePolicy,
    #[serde(default)]
    pub phone_discoverability: AudiencePolicy,
    #[serde(default)]
    pub forward_attribution: AudiencePolicy,
    #[serde(default)]
    pub who_can_call: AudiencePolicy,
    #[serde(default)]
    pub who_can_invite: AudiencePolicy,
    #[serde(default)]
    pub last_seen_visibility: AudiencePolicy,
    #[serde(default)]
    pub birthday_visibility: AudiencePolicy,
    #[serde(default)]
    pub self_destruct_period: i32,
    pub etag: String,
}

#[derive(Serialize, Deserialize)]
#[serde(default)]
pub struct AudiencePolicy {
    pub audience: String,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

impl Default for AudiencePolicy {
    fn default() -> Self {
        Self {
            audience: "AUDIENCE_UNSPECIFIED".into(),
            allow: Vec::new(),
            deny: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
}

impl Client {
    pub fn new() -> Result<Self, Error> {
        Self::with_http_settings(|builder| builder)
    }

    pub fn with_http_settings(
        configure: impl FnOnce(reqwest::ClientBuilder) -> reqwest::ClientBuilder,
    ) -> Result<Self, Error> {
        let http = configure(reqwest::Client::builder())
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| Error::Transport)?;
        Ok(Self { http })
    }

    pub async fn accept_call(
        &self,
        session: &str,
        incoming: &CallState,
        device_instance_id: Option<&str>,
    ) -> Result<CallConnection, Error> {
        if !valid_id(&incoming.call_id) || incoming.version.is_empty() {
            return Err(Error::InvalidIdentifier);
        }
        let mut body = json!({
            "callId": incoming.call_id,
            "expectedVersion": incoming.version
        });
        if let Some(device) = device_instance_id {
            body["deviceInstanceId"] = json!(device);
        }
        self.call_request(session, "calls:acceptCall", body).await
    }

    pub async fn call(
        &self,
        session: &str,
        callee_id: &str,
        call_type: CallType,
        idempotency_key: uuid::Uuid,
    ) -> Result<CallConnection, Error> {
        if !valid_id(callee_id) {
            return Err(Error::InvalidIdentifier);
        }
        let body = json!({
            "calleeId": callee_id,
            "callType": call_type,
            "idempotencyKey": idempotency_key.to_string(),
        });
        self.call_request(session, "calls:initiateCall", body).await
    }

    pub async fn end_call(&self, session: &str, call: &CallState) -> Result<CallState, Error> {
        if !valid_id(&call.call_id) || call.version.is_empty() {
            return Err(Error::InvalidIdentifier);
        }
        let body = json!({
            "callId": call.call_id,
            "expectedVersion": call.version,
            "endReason": "END_REASON_HANGUP",
        });
        self.call_request(session, "calls:endCall", body).await
    }

    pub async fn add_contact(
        &self,
        session: &str,
        contact_id: &str,
        name: &str,
        last_name: Option<&str>,
    ) -> Result<Value, Error> {
        if !valid_id(contact_id) {
            return Err(Error::InvalidIdentifier);
        }
        let session = Session::decode(session)?;
        let mut url = user_url(&session, "contacts");
        url.query_pairs_mut().append_pair("contactId", contact_id);
        self.send(
            &session,
            Method::POST,
            url,
            Some(json!({
                "name": name, "lastName": last_name,
            })),
        )
        .await
    }

    pub async fn cancel_call(&self, session: &str, call: &CallState) -> Result<CallState, Error> {
        if !valid_id(&call.call_id) || call.version.is_empty() {
            return Err(Error::InvalidIdentifier);
        }
        let body = json!({
            "callId": call.call_id,
            "expectedVersion": call.version,
        });
        self.call_request(session, "calls:cancelCall", body).await
    }

    pub async fn privacy_settings(&self, session: &str) -> Result<PrivacySettings, Error> {
        let session = Session::decode(session)?;
        let url = user_url(&session, "privacySettings");
        self.send(&session, Method::GET, url, None).await
    }

    pub async fn update_privacy(
        &self,
        session: &str,
        settings: &PrivacySettings,
    ) -> Result<PrivacySettings, Error> {
        let session = Session::decode(session)?;
        let url = user_url(&session, "privacySettings");
        let body = serde_json::to_value(settings).map_err(|_| Error::InvalidResponse)?;
        self.send(&session, Method::PATCH, url, Some(body)).await
    }

    async fn call_request<T: DeserializeOwned>(
        &self,
        session: &str,
        operation: &str,
        body: Value,
    ) -> Result<T, Error> {
        let session = Session::decode(session)?;
        self.send(&session, Method::POST, call_url(operation), Some(body))
            .await
    }

    async fn send<T: DeserializeOwned>(
        &self,
        session: &Session,
        method: Method,
        url: Url,
        body: Option<Value>,
    ) -> Result<T, Error> {
        let mut request = self
            .http
            .request(method, url)
            .bearer_auth(&session.access_token);
        if let Some(key) = &session.validation_key {
            request = request.header("x-wbid-sdk-validation-key", key);
        }
        if let Some(body) = &body {
            request = request.json(body);
        }
        let response = request.send().await.map_err(|_| Error::Transport)?;
        if !response.status().is_success() {
            return Err(Error::Http(response.status()));
        }
        response.json().await.map_err(|_| Error::InvalidResponse)
    }
}

fn endpoint(path: &[&str]) -> Url {
    let mut url = Url::parse(ORIGIN).expect("constant WB Chat origin");
    url.path_segments_mut()
        .expect("HTTPS origin")
        .pop_if_empty()
        .extend(path);
    url
}

fn user_url(session: &Session, method: &str) -> Url {
    endpoint(&["api", "platform", "v2", "users", &session.user_id, method])
}

fn call_url(operation: &str) -> Url {
    endpoint(&["api", "vcs", "v1", "p2p", operation])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p2p_calls_use_the_vcs_api() {
        assert_eq!(
            call_url("calls:initiateCall").as_str(),
            "https://chat.wb.ru/api/vcs/v1/p2p/calls:initiateCall"
        );
    }
}
