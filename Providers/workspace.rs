//! VK WorkSpace (VK Teams) guest-call TURN provider.
//!
//! Opens a guest session and creates a call to obtain a short-lived assignment.
//! Each assignment is shared by a bounded cohort of independent TURN workers.

use crate::providers::{Provider, ProviderBootstrap};
use crate::transport::turn::TurnCredentials;
use crate::{Error, Result};
use async_trait::async_trait;
use reqwest::Client;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;
use uuid::Uuid;

const WORKSPACE_API: &str = "https://u.myteam.vmailru.net/api/v149";
const CALLS_API: &str = "https://calls.okcdn.ru/fb.do";
/// Public WorkSpace web-client key used by the guest web flow.
const CALLS_APP_KEY: &str = "CIAPPDKGDIHBABABA";
/// The relay refused the 21st concurrent allocation on one assignment.
const WORKERS_PER_CREDENTIAL: usize = 20;
const CREDENTIAL_TTL: Duration = Duration::from_secs(360);
const RETRY_DELAY: Duration = Duration::from_secs(5);

pub struct WorkspaceProvider;

#[derive(Default)]
pub struct WorkspacePool {
    cohorts: Mutex<HashMap<usize, Cached>>,
}

struct Cached {
    assignment: std::result::Result<ProviderBootstrap, String>,
    expires_at: Instant,
}

impl WorkspacePool {
    pub async fn acquire(&self, worker: usize) -> Result<ProviderBootstrap> {
        let cohort = worker / WORKERS_PER_CREDENTIAL;
        let mut cohorts = self.cohorts.lock().await;
        if let Some(entry) = cohorts.get(&cohort) {
            if Instant::now() < entry.expires_at {
                return entry.assignment.clone().map_err(Error::Provider);
            }
        }
        let assignment = WorkspaceProvider.bootstrap(&Value::Null).await;
        let (cached, ttl) = match &assignment {
            Ok(bootstrap) => (Ok(bootstrap.clone()), CREDENTIAL_TTL),
            Err(error) => (Err(error.to_string()), RETRY_DELAY),
        };
        cohorts.insert(
            cohort,
            Cached {
                assignment: cached,
                expires_at: Instant::now() + ttl,
            },
        );
        assignment
    }
}

#[async_trait]
impl Provider for WorkspaceProvider {
    async fn bootstrap(&self, _data: &Value) -> Result<ProviderBootstrap> {
        let device = Uuid::new_v4().to_string();
        let http = Http::new()?;
        let guest = http.guest_token().await?;
        let aim_sid = http.start_guest_session(&guest, &device).await?;
        let grant = http.call_grant(&aim_sid).await?;
        let session_key = http.anonym_login(&grant.token, &device).await?;
        let call = http.start_conversation(&session_key, &grant.token).await?;
        Ok(ProviderBootstrap {
            turn: vec![turn_credentials(&call)?],
            workers_per_credential: WORKERS_PER_CREDENTIAL,
            ..ProviderBootstrap::default()
        })
    }
}

struct Guest {
    token: String,
    sn: String,
}

struct Grant {
    token: String,
}

struct Http {
    client: Client,
}

impl Http {
    fn new() -> Result<Self> {
        let client = crate::egress::configure_http(Client::builder())
            .timeout(Duration::from_secs(15))
            .user_agent(
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
            )
            .cookie_store(true)
            .build()
            .map_err(|_| provider_error("client initialization"))?;
        Ok(Self { client })
    }

    async fn guest_token(&self) -> Result<Guest> {
        let name = format!("tots-{}", &Uuid::new_v4().simple().to_string()[..8]);
        let body = json!({
            "reqId": Uuid::new_v4().to_string(),
            "params": {"name": name, "scopes": ["calls/probe"]},
        });
        let value = self
            .request(
                "guest authorization",
                &format!("{WORKSPACE_API}/rapi/auth/guest"),
                &Payload::Json(body),
                None,
            )
            .await?;
        let results = value
            .pointer("/results")
            .filter(|_| status_code(&value) == Some(20000))
            .ok_or_else(|| rejected("guest authorization", &value))?;
        let token = field_str(results, "token")?;
        let sn = field_str(results, "sn")?;
        Ok(Guest { token, sn })
    }

    async fn start_guest_session(&self, guest: &Guest, device: &str) -> Result<String> {
        let mut fields = workspace_client_fields();
        fields.extend([
            ("a".into(), guest.token.clone()),
            (
                "ts".into(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
                    .to_string(),
            ),
            ("userSn".into(), guest.sn.clone()),
            ("deviceId".into(), device.to_owned()),
        ]);
        let value = self
            .request(
                "guest session",
                &format!("{WORKSPACE_API}/wim/aim/startSession"),
                &Payload::Form(fields),
                None,
            )
            .await?;
        let response = value
            .get("response")
            .ok_or_else(|| rejected("guest session", &value))?;
        if response.get("statusCode").and_then(Value::as_i64) != Some(200) {
            return Err(rejected("guest session", &value));
        }
        // The AIM session id is spelled `aimsid` in the wire reply.
        let data = response.get("data").unwrap_or(response);
        field(data, &["aimsid", "aimSid", "aim_sid"])
            .ok_or_else(|| rejected("guest session", &value))
    }

    async fn call_grant(&self, aim_sid: &str) -> Result<Grant> {
        let body = json!({
            "reqId": Uuid::new_v4().to_string(),
            "aimsid": aim_sid,
        });
        let value = self
            .request(
                "call grant",
                &format!("{WORKSPACE_API}/rapi/okcalls/getAuthToken"),
                &Payload::Json(body),
                Some(aim_sid),
            )
            .await?;
        let results = value
            .pointer("/results")
            .filter(|_| status_code(&value) == Some(20000))
            .ok_or_else(|| rejected("call grant", &value))?;
        let token = field_str(results, "token")?;
        let api_server = results
            .get("apiServer")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !api_server.is_empty() {
            let host = url::Url::parse(api_server)
                .ok()
                .and_then(|url| url.host_str().map(str::to_owned))
                .unwrap_or_default();
            if !host.eq_ignore_ascii_case("calls.okcdn.ru") {
                return Err(provider_error("call grant returned an unexpected service"));
            }
        }
        Ok(Grant { token })
    }

    async fn anonym_login(&self, token: &str, device: &str) -> Result<String> {
        let session = json!({
            "auth_token": token,
            "device_id": device,
            "version": 3,
            "client_version": "1.1",
            "client_type": "SDK_JS",
        })
        .to_string();
        let value = self
            .calls(
                "call session",
                "auth.anonymLogin",
                vec![("session_data".into(), session)],
            )
            .await?;
        value
            .get("session_key")
            .and_then(Value::as_str)
            .filter(|key| !key.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| provider_error("call session rejected"))
    }

    async fn start_conversation(&self, session_key: &str, anonym_token: &str) -> Result<Value> {
        self.calls(
            "create guest call",
            "vchat.startConversation",
            vec![
                ("conversationId".into(), Uuid::new_v4().to_string()),
                ("session_key".into(), session_key.to_owned()),
                ("anonymToken".into(), anonym_token.to_owned()),
                ("isVideo".into(), "false".into()),
                ("protocolVersion".into(), "6".into()),
                ("createJoinLink".into(), "true".into()),
            ],
        )
        .await
    }

    async fn calls(
        &self,
        step: &str,
        method: &str,
        mut fields: Vec<(String, String)>,
    ) -> Result<Value> {
        fields.push(("method".into(), method.to_owned()));
        fields.push(("format".into(), "JSON".into()));
        fields.push(("application_key".into(), CALLS_APP_KEY.into()));
        let value = self
            .request(step, CALLS_API, &Payload::Form(fields), None)
            .await?;
        match value.get("error_code").and_then(Value::as_i64) {
            None | Some(0) => Ok(value),
            Some(_) => Err(rejected(step, &value)),
        }
    }

    async fn request(
        &self,
        step: &str,
        url: &str,
        payload: &Payload,
        aim_sid: Option<&str>,
    ) -> Result<Value> {
        let (body, content_type) = payload.encode();
        let mut request = self
            .client
            .post(url)
            .header(reqwest::header::ORIGIN, "https://myteam.mail.ru")
            .header(reqwest::header::REFERER, "https://myteam.mail.ru/")
            .header(reqwest::header::CONTENT_TYPE, content_type);
        if let Some(aim_sid) = aim_sid {
            request = request.header("X-Teams-Aimsid", aim_sid);
        }
        let response = request
            .body(body)
            .send()
            .await
            .map_err(|_| provider_error(step))?;
        let bytes = response.bytes().await.map_err(|_| provider_error(step))?;
        serde_json::from_slice(&bytes).map_err(|_| provider_error(step))
    }
}

enum Payload {
    Json(Value),
    Form(Vec<(String, String)>),
}

impl Payload {
    fn encode(&self) -> (String, &'static str) {
        match self {
            Self::Json(value) => (value.to_string(), "application/json"),
            Self::Form(fields) => {
                let mut serializer = url::form_urlencoded::Serializer::new(String::new());
                for (name, value) in fields {
                    serializer.append_pair(name, value);
                }
                (serializer.finish(), "application/x-www-form-urlencoded")
            }
        }
    }
}

fn status_code(value: &Value) -> Option<i64> {
    value.pointer("/status/code").and_then(Value::as_i64)
}

fn field_str(object: &Value, name: &str) -> Result<String> {
    field(object, &[name]).ok_or_else(|| provider_error("call service response is incomplete"))
}

/// First non-empty string value among `names`.
///
/// The AIM and call services disagree on key casing between endpoints
/// (`aimsid` vs `aimSid`), so callers list the spellings they accept.
fn field(object: &Value, names: &[&str]) -> Option<String> {
    names.iter().find_map(|name| {
        object
            .get(*name)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    })
}

/// Sanitized rejection that still says *which* status the service reported.
///
/// Only numeric protocol codes are included: response bodies of these
/// endpoints echo the guest token, the invitation and account identifiers.
fn rejected(step: &str, value: &Value) -> Error {
    let mut detail = format!("VK WorkSpace: {step} rejected");
    if let Some(code) = status_code(value) {
        detail.push_str(&format!(" (status {code})"));
    }
    if let Some(code) = value.pointer("/error/error_code").and_then(Value::as_i64) {
        detail.push_str(&format!(" (error {code})"));
    }
    if let Some(code) = value.get("error_code").and_then(Value::as_i64) {
        detail.push_str(&format!(" (error {code})"));
    }
    Error::Provider(detail)
}

fn find_turn_server(value: &Value) -> Option<&Value> {
    match value {
        Value::Object(object) => object
            .get("turn_server")
            .filter(|server| server.is_object())
            .or_else(|| object.values().find_map(find_turn_server)),
        Value::Array(values) => values.iter().find_map(find_turn_server),
        _ => None,
    }
}

fn turn_credentials(joined: &Value) -> Result<TurnCredentials> {
    let server = find_turn_server(joined)
        .or_else(|| {
            joined
                .get("iceServers")
                .and_then(Value::as_array)
                .and_then(|servers| servers.iter().find(|server| !server.is_null()))
        })
        .ok_or_else(|| provider_error("call service issued no TURN assignment"))?;
    let username = server
        .get("username")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let credential = server
        .get("credential")
        .or_else(|| server.get("password"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let urls: Vec<String> = match server.get("urls").or_else(|| server.get("url")) {
        Some(Value::String(url)) => vec![url.clone()],
        Some(Value::Array(urls)) => urls
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    };
    let urls: Vec<String> = urls
        .into_iter()
        .filter(|url| {
            let low = url.to_ascii_lowercase();
            (low.starts_with("turn:") || low.starts_with("turns:"))
                && !low.contains("transport=tcp")
        })
        .collect();
    if username.is_empty() || credential.is_empty() || urls.is_empty() {
        return Err(provider_error(
            "call service issued no usable TURN assignment",
        ));
    }
    Ok(TurnCredentials {
        urls,
        username: username.to_owned(),
        password: credential.to_owned(),
        ca_pem: None,
    })
}

/// Fields the WorkSpace web client sends while starting a guest session. These
/// are public protocol identifiers of the web client, not account secrets.
fn workspace_client_fields() -> Vec<(String, String)> {
    [
        ("k", "ic1zmlWFTdkiTnkL"),
        ("view", "online"),
        ("clientName", "webVKTeams"),
        ("language", "en-US"),
        ("sessionTimeout", "2592000"),
        (
            "assertCaps",
            "094613584C7F11D18222444553540000,0946135C4C7F11D18222444553540000",
        ),
        ("events", "myInfo,presence,webrtcMsg"),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .collect()
}

fn provider_error(detail: &str) -> Error {
    Error::Provider(format!("VK WorkSpace: {detail}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_turn_assignment_from_a_join_answer() {
        let answer = json!({
            "error_code": 0,
            "turn_server": {
                "username": "guest-user",
                "credential": "guest-password",
                "urls": [
                    "turn:turn.okcdn.ru:3478?transport=udp",
                    "turn:turn.okcdn.ru:3478?transport=tcp"
                ]
            }
        });
        let credentials = turn_credentials(&json!({"result": answer})).unwrap();
        assert_eq!(credentials.username, "guest-user");
        assert_eq!(
            credentials.urls,
            vec!["turn:turn.okcdn.ru:3478?transport=udp"]
        );
        assert!(turn_credentials(&json!({"turn_server": {}})).is_err());
    }
}
