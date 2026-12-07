//! VK WorkSpace (VK Teams) guest-call TURN provider.
//!
//! A VK WorkSpace guest invitation (`https://calls.myteam.mail.ru/join/<code>`)
//! is enough to obtain a TURN assignment anonymously: the provider opens a guest
//! session against the WorkSpace API, exchanges it for a call-service token and
//! joins the conversation as a guest. The join answer carries TURN credentials
//! that ToTS workers use as the relay to the ToTS server.
//!
//! No VK account, cookie, application key or token is configured on the client.
//! The guest name is generated per join and the credentials are cached for a
//! short window because one assignment can back many independent allocations.

use crate::providers::{turn_workers, Provider, ProviderBootstrap};
use crate::transport::turn::{TurnCredentials, TurnUdpPath};
use crate::{Error, Result};
use async_trait::async_trait;
use reqwest::Client;
use serde_json::{json, Map, Value};
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use uuid::Uuid;

const WORKSPACE_API: &str = "https://u.myteam.vmailru.net/api/v150";
const CALLS_API: &str = "https://calls.okcdn.ru/fb.do";
/// Public WorkSpace web-client key used by the guest web flow.
const CALLS_APP_KEY: &str = "CIAPPDKGDIHBABABA";
const INVITE_HOST: &str = "calls.myteam.mail.ru";
const MAX_LINKS: usize = 8;
/// Simultaneous allocations the provider relay accepts for one assignment.
///
/// Measured against a live VK WorkSpace guest assignment: allocations 1..=20
/// succeed and the 21st is refused with `486 Allocation Quota Reached`. A
/// different relay deployment may allow more, so the value can be raised (or
/// lowered) with `workers_per_credential` in the provider data.
pub const WORKERS_PER_CREDENTIAL: usize = 20;
const MAX_WORKERS_PER_CREDENTIAL: usize = 64;
/// One guest assignment backs many allocations, but the call service issues a
/// fresh one on every join. Reuse it for a few minutes and then refetch.
const CREDENTIAL_TTL: Duration = Duration::from_secs(360);
const CAPTCHA_TIMEOUT: Duration = Duration::from_secs(90);

pub struct WorkspaceProvider;

/// Validated guest invitation links from `provider_data["vk-workspace"]`.
pub fn call_links(data: &Value) -> Result<Vec<String>> {
    let object = data
        .as_object()
        .ok_or_else(|| Error::Config("vk-workspace provider_data must be an object".into()))?;
    let mut links = Vec::new();
    match object.get("call_links").or_else(|| object.get("links")) {
        Some(Value::Array(values)) => {
            for value in values {
                let link = value.as_str().ok_or_else(|| {
                    Error::Config("vk-workspace call_links must be strings".into())
                })?;
                links.push(canonical_link(link)?);
            }
        }
        Some(Value::String(link)) => links.push(canonical_link(link)?),
        Some(_) => {
            return Err(Error::Config(
                "vk-workspace call_links must be a string or an array".into(),
            ))
        }
        None => {
            let link = object
                .get("join_link")
                .or_else(|| object.get("url"))
                .or_else(|| object.get("call_link"))
                .and_then(Value::as_str)
                .ok_or_else(|| Error::Config("vk-workspace requires a guest call link".into()))?;
            links.push(canonical_link(link)?);
        }
    }
    if links.is_empty() || links.len() > MAX_LINKS {
        return Err(Error::Config(format!(
            "vk-workspace requires 1..={MAX_LINKS} guest call links"
        )));
    }
    Ok(links)
}

/// Guest invite code from a WorkSpace call link.
pub fn invite_code(link: &str) -> Result<String> {
    let url = url::Url::parse(link)
        .map_err(|_| Error::Config("vk-workspace call link is not a URL".into()))?;
    if url.scheme() != "https"
        || url
            .host_str()
            .map(|host| !host.eq_ignore_ascii_case(INVITE_HOST))
            .unwrap_or(true)
        || !url.username().is_empty()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(Error::Config(
            "vk-workspace call link must be https://calls.myteam.mail.ru/join/<code>".into(),
        ));
    }
    let code = url
        .path()
        .strip_prefix("/join/")
        .ok_or_else(|| Error::Config("vk-workspace call link is missing /join/".into()))?
        .trim_end_matches('/');
    if code.is_empty()
        || code.len() > 128
        || !code
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(Error::Config(
            "vk-workspace invite code has an unsupported form".into(),
        ));
    }
    Ok(code.to_owned())
}

fn canonical_link(link: &str) -> Result<String> {
    let code = invite_code(link.trim())?;
    Ok(format!("https://{INVITE_HOST}/join/{code}"))
}

/// Allocations one assignment may back, from provider data or the measured
/// default.
pub fn workers_per_credential(data: &Value) -> Result<usize> {
    let value = data
        .as_object()
        .and_then(|object| object.get("workers_per_credential"))
        .map(|value| {
            value
                .as_u64()
                .filter(|value| (1..=MAX_WORKERS_PER_CREDENTIAL as u64).contains(value))
                .map(|value| value as usize)
                .ok_or_else(|| {
                    Error::Config(format!(
                        "vk-workspace workers_per_credential must be 1..={MAX_WORKERS_PER_CREDENTIAL}"
                    ))
                })
        })
        .transpose()?;
    Ok(value.unwrap_or(WORKERS_PER_CREDENTIAL))
}

/// Worker slots the configured links can serve.
///
/// Every link yields one guest assignment, and one assignment backs one worker
/// cohort, so the capacity is known before the first network request.
pub fn worker_capacity(data: &Value) -> Result<usize> {
    Ok(turn_workers::capacity(
        call_links(data)?.len(),
        workers_per_credential(data)?,
    ))
}

/// Open this worker's own allocation through the assignment that owns its
/// cohort.
pub async fn connect_worker(
    bootstrap: &ProviderBootstrap,
    worker: usize,
    peer: SocketAddr,
) -> Result<TurnUdpPath> {
    turn_workers::connect_worker(bootstrap, worker, peer).await
}

/// Cached anonymous assignment for one link set.
///
/// A single guest join is good for a whole worker cohort: every worker still
/// opens its own TURN allocation, but the call service is asked once per
/// credential generation instead of once per worker.
#[derive(Default)]
pub struct WorkspacePool {
    cached: Mutex<Option<Cached>>,
}

struct Cached {
    key: String,
    bootstrap: ProviderBootstrap,
    expires_at: Instant,
}

impl WorkspacePool {
    pub async fn acquire(&self, data: &Value) -> Result<ProviderBootstrap> {
        let links = call_links(data)?;
        let key = links.join("\n");
        let mut cached = self.cached.lock().await;
        if let Some(entry) = cached.as_ref() {
            if entry.key == key && Instant::now() < entry.expires_at {
                return Ok(entry.bootstrap.clone());
            }
        }
        let bootstrap = WorkspaceProvider
            .assignments(&links, workers_per_credential(data)?)
            .await?;
        *cached = Some(Cached {
            key,
            bootstrap: bootstrap.clone(),
            expires_at: Instant::now() + CREDENTIAL_TTL,
        });
        Ok(bootstrap)
    }

    /// Drops the cached assignment after a worker could not use it, so the next
    /// worker joins again instead of retrying an expired credential.
    pub async fn invalidate(&self) {
        *self.cached.lock().await = None;
    }
}

#[async_trait]
impl Provider for WorkspaceProvider {
    async fn bootstrap(&self, data: &Value) -> Result<ProviderBootstrap> {
        let links = call_links(data)?;
        self.assignments(&links, workers_per_credential(data)?)
            .await
    }
}

impl WorkspaceProvider {
    /// One guest assignment per configured link, in configuration order.
    ///
    /// The order matters: [`turn_workers`] maps a worker to an assignment by
    /// `worker / WORKERS_PER_CREDENTIAL`, so the position of a link defines the
    /// cohort it serves.
    async fn assignments(
        &self,
        links: &[String],
        workers_per_credential: usize,
    ) -> Result<ProviderBootstrap> {
        let mut turn = Vec::with_capacity(links.len());
        let mut failed = 0usize;
        let mut last_error = None;
        for link in links {
            match self.join(link).await {
                Ok(bootstrap) => turn.extend(bootstrap.turn),
                Err(error) => {
                    failed = failed.saturating_add(1);
                    last_error = Some(error);
                }
            }
        }
        if turn.is_empty() {
            // Surface the provider's own sanitized reason: "rejected (status
            // 45000)" is actionable, "no assignment" is not.
            return Err(match last_error {
                Some(error) => Error::Provider(format!(
                    "VK WorkSpace: no guest link produced a TURN assignment ({error})"
                )),
                None => provider_error("no guest link produced a TURN assignment"),
            });
        }
        if failed > 0 {
            tracing::warn!(
                joined = links.len() - failed,
                failed,
                "VK WorkSpace guest links partially unavailable"
            );
        }
        Ok(ProviderBootstrap {
            turn,
            stun_urls: Vec::new(),
            signalling: json!({"provider": "vk-workspace", "links": links.len() - failed}),
            workers_per_credential,
        })
    }

    async fn join(&self, link: &str) -> Result<ProviderBootstrap> {
        let code = invite_code(link)?;
        let device = Uuid::new_v4().simple().to_string();
        let http = Http::new()?;
        let guest = http.guest_token(&code).await?;
        let aim_sid = http.start_guest_session(&guest, &device).await?;
        let grant = http.call_grant(&aim_sid).await?;
        let session_key = http.anonym_login(&grant.token, &device).await?;
        let joined = http
            .join_conversation(&code, &session_key, &grant.token)
            .await?;
        let credentials = turn_credentials(&joined)?;
        Ok(ProviderBootstrap {
            turn: vec![credentials],
            stun_urls: Vec::new(),
            signalling: json!({"provider": "vk-workspace", "invite": code}),
            workers_per_credential: WORKERS_PER_CREDENTIAL,
        })
    }
}

struct Guest {
    token: String,
    sn: String,
    ts: i64,
}

struct Grant {
    token: String,
}

struct Http {
    client: Client,
    solver: Option<captcha_solver::Solver>,
}

impl Http {
    fn new() -> Result<Self> {
        let client = crate::egress::configure_http(Client::builder())
            .timeout(Duration::from_secs(15))
            .user_agent("ToTS/0.1")
            .cookie_store(true)
            .build()
            .map_err(|_| provider_error("client initialization"))?;
        let solver = match crate::egress::local_address() {
            Some(address) => captcha_solver::Solver::pinned(address.into()).ok(),
            None => captcha_solver::Solver::new().ok(),
        };
        Ok(Self { client, solver })
    }

    async fn guest_token(&self, code: &str) -> Result<Guest> {
        let name = format!("tots-{}", &Uuid::new_v4().simple().to_string()[..8]);
        let body = json!({
            "reqId": Uuid::new_v4().to_string(),
            "params": {"name": name, "scopes": [format!("calls/{code}")]},
        });
        let value = self
            .request(
                "guest invitation",
                &format!("{WORKSPACE_API}/rapi/auth/guest"),
                &Payload::Json(body),
            )
            .await?;
        let results = value
            .pointer("/results")
            .filter(|_| status_code(&value) == Some(20000))
            .ok_or_else(|| rejected("guest invitation", &value))?;
        let token = field_str(results, "token")?;
        let sn = field_str(results, "sn")?;
        let ts = results
            .get("ts")
            .and_then(Value::as_i64)
            .filter(|ts| *ts > 0)
            .ok_or_else(|| rejected("guest invitation", &value))?;
        Ok(Guest { token, sn, ts })
    }

    async fn start_guest_session(&self, guest: &Guest, device: &str) -> Result<String> {
        let mut fields = workspace_client_fields();
        fields.extend([
            ("a".into(), guest.token.clone()),
            ("ts".into(), guest.ts.to_string()),
            ("userSn".into(), guest.sn.clone()),
            ("deviceId".into(), device.to_owned()),
        ]);
        let value = self
            .request(
                "guest session",
                &format!("{WORKSPACE_API}/wim/aim/startSession"),
                &Payload::Form(fields),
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
            "client_version": 1.1,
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

    async fn join_conversation(
        &self,
        code: &str,
        session_key: &str,
        anonym_token: &str,
    ) -> Result<Value> {
        self.calls(
            "join as guest",
            "vchat.joinConversationByLink",
            vec![
                ("joinLink".into(), code.to_owned()),
                ("session_key".into(), session_key.to_owned()),
                ("anonymToken".into(), anonym_token.to_owned()),
                ("isVideo".into(), "false".into()),
                ("protocolVersion".into(), "6".into()),
                ("capabilities".into(), "253F".into()),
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
            .request(step, CALLS_API, &Payload::Form(fields))
            .await?;
        match value.get("error_code").and_then(Value::as_i64) {
            None | Some(0) => Ok(value),
            Some(_) => Err(rejected(step, &value)),
        }
    }

    async fn request(&self, step: &str, url: &str, payload: &Payload) -> Result<Value> {
        let value = self.exchange(step, url, payload).await?;
        let Ok(challenge) = captcha_solver::Challenge::from_json(&value) else {
            return Ok(value);
        };
        let token = self.solve_captcha(&challenge).await?;
        let retry = payload.with_fields(&challenge.retry_fields(&token));
        let value = self.exchange(step, url, &retry).await?;
        if captcha_solver::is_captcha(&value) {
            return Err(provider_error("captcha rejected"));
        }
        Ok(value)
    }

    async fn solve_captcha(&self, challenge: &captcha_solver::Challenge) -> Result<String> {
        let solver = self
            .solver
            .as_ref()
            .ok_or_else(|| provider_error("captcha solver unavailable"))?;
        tokio::time::timeout(CAPTCHA_TIMEOUT, solver.solve(challenge))
            .await
            .map_err(|_| provider_error("captcha timed out"))?
            .map_err(|_| provider_error("captcha not solved"))
    }

    async fn exchange(&self, step: &str, url: &str, payload: &Payload) -> Result<Value> {
        let (body, content_type) = payload.encode();
        let response = self
            .client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, content_type)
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
    fn with_fields(&self, extra: &[(String, String)]) -> Self {
        match self {
            Self::Json(value) => {
                let mut object = value.as_object().cloned().unwrap_or_else(Map::new);
                for (name, value) in extra {
                    object.insert(name.clone(), Value::String(value.clone()));
                }
                Self::Json(Value::Object(object))
            }
            Self::Form(fields) => {
                let mut fields = fields.clone();
                for (name, value) in extra {
                    fields.push((name.clone(), value.clone()));
                }
                Self::Form(fields)
            }
        }
    }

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

fn turn_credentials(joined: &Value) -> Result<TurnCredentials> {
    let server = joined
        .get("turn_server")
        .filter(|server| server.is_object())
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
            "094613584C7F11D18222444553540000,0946135C4C7F11D18222444553540000,0946135b4c7f11d18222444553540000,0946135E4C7F11D18222444553540000,AABC2A1AF270424598B36993C6231952,1f99494e76cbc880215d6aeab8e42268,A20C362CD4944B6EA3D1E77642201FD8,B5ED3E51C7AC4137B5926BC686E7A60D,094613504c7f11d18222444553540000,094613514c7f11d18222444553540000,094613564c7f11d18222444553540000,094613503c7f11d18222444553540000",
        ),
        (
            "interestCaps",
            "8eec67ce70d041009409a7c1602a5c84,094613504c7f11d18222444553540000,094613514c7f11d18222444553540000,094613564c7f11d18222444553540000",
        ),
        ("subscriptions", "[{\"type\":\"status\"}]"),
        (
            "events",
            "myInfo,presence,buddylist,typing,hiddenChat,hist,mchat,sentIM,imState,dataIM,offlineIM,userAddedToBuddyList,service,lifestream,apps,permitDeny,diff,webrtcMsg",
        ),
        (
            "includePresenceFields",
            "aimId,displayId,friendly,friendlyName,state,userType,statusMsg,statusTime,ssl,mute,counterEnabled,abContactName,abPhoneNumber,abPhones,official,quiet,autoAddition,largeIconId,nick,userState",
        ),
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

    fn data(link: &str) -> Value {
        json!({"call_links": [link]})
    }

    #[test]
    fn accepts_only_guest_invitation_links() {
        let code = invite_code("https://calls.myteam.mail.ru/join/AbC-123_x").unwrap();
        assert_eq!(code, "AbC-123_x");
        for link in [
            "http://calls.myteam.mail.ru/join/abc",
            "https://calls.myteam.mail.ru/join/",
            "https://calls.myteam.mail.ru/other/abc",
            "https://evil.example/join/abc",
            "https://calls.myteam.mail.ru/join/abc?x=1",
            "https://user@calls.myteam.mail.ru/join/abc",
            "https://calls.myteam.mail.ru/join/a b",
        ] {
            assert!(invite_code(link).is_err(), "{link}");
        }
    }

    #[test]
    fn normalizes_links_and_rejects_duplicates_of_the_wrong_shape() {
        let links = call_links(&data("https://calls.myteam.mail.ru/join/abc")).unwrap();
        assert_eq!(
            links,
            vec!["https://calls.myteam.mail.ru/join/abc".to_owned()]
        );
        assert!(call_links(&json!({})).is_err());
        assert!(call_links(&json!({"call_links": []})).is_err());
        assert!(call_links(&json!({"call_links": ["https://x/"]})).is_err());
    }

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
        let credentials = turn_credentials(&answer).unwrap();
        assert_eq!(credentials.username, "guest-user");
        assert_eq!(
            credentials.urls,
            vec!["turn:turn.okcdn.ru:3478?transport=udp"]
        );
        assert!(turn_credentials(&json!({"turn_server": {}})).is_err());
    }

    #[tokio::test]
    async fn pool_rejects_missing_links_before_any_request() {
        let pool = WorkspacePool::default();
        assert!(pool.acquire(&json!({})).await.is_err());
    }
}
