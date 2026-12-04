//! MAX transport provider.
//!
//! The transport reuses a real MAX account session instead of impersonating the
//! mobile application:
//!
//! 1. `--max_connect` (desktop) or the LaLune WebView (phones) logs the user in
//!    and records the group that will carry the call. That step yields the web
//!    session (`access_token`, `device_id`, browser `user_agent`) and `group_id`.
//! 2. This provider logs into MAX with that session over the web WebSocket,
//!    exchanges the account call token for a Calls session, starts/joins the
//!    call *inside the bound group* and reads the ICE/TURN assignment for it.
//! 3. Workers carry the tunnel through that TURN allocation; the ToTS server is
//!    the exit to the Internet, exactly like the VK provider.
//!
//! No anonymous MAX account is created and no throw-away private group is
//! spawned: the call belongs to the account's own group, which is what the MAX
//! web client itself does when the user joins a call there.

use crate::providers::{Provider, ProviderBootstrap};
use crate::transport::turn::TurnCredentials;
use crate::{Error, Result};
use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
};

const MAX_WEB_ORIGIN: &str = "https://web.max.ru";
const MAX_WS_URL: &str = "wss://api.oneme.ru/websocket";
const MAX_WS_FALLBACK: &str = "wss://ws-api.oneme.ru/websocket";
const CALLS_API_URL: &str = "https://calls.okcdn.ru/fb.do";
const CALLS_APPLICATION_KEY: &str = "CNHIJPLGDIHBABABA";
const CALLS_PROTOCOL_VERSION: &str = "5";
const CALLS_CLIENT_VERSION: &str = "1.1";
const WEB_APP_VERSION: &str = "26.12.1";
const DEFAULT_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36";
/// MAX hands out short-lived TURN credentials. A cached generation is reused
/// until shortly before the timestamp embedded in its username expires.
const TURN_REFRESH_MARGIN: Duration = Duration::from_secs(90);
const MAX_WS_TIMEOUT: Duration = Duration::from_secs(20);

// MAX web application opcodes.
const OP_SESSION_INIT: u16 = 6;
const OP_LOGIN: u16 = 19;
const OP_CALL_TOKEN: u16 = 158;

pub struct MaxProvider;

/// One shared MAX call session can back many independent TURN allocations, so
/// the provider logs in once per credential generation instead of once per
/// worker. Without this a 50-worker start would issue 50 logins and 50 group
/// calls from a single account within a second.
#[derive(Default)]
pub struct MaxPool {
    cached: Mutex<Option<Cached>>,
}

struct Cached {
    key: String,
    bootstrap: ProviderBootstrap,
    expires_at: Instant,
}

impl MaxPool {
    pub async fn acquire(&self, data: &Value) -> Result<ProviderBootstrap> {
        let key = cache_key(data)?;
        let mut cached = self.cached.lock().await;
        if let Some(entry) = cached.as_ref() {
            if entry.key == key && Instant::now() < entry.expires_at {
                return Ok(entry.bootstrap.clone());
            }
        }
        let bootstrap = MaxProvider.bootstrap(data).await?;
        let ttl = turn_ttl(&bootstrap).unwrap_or(Duration::from_secs(240));
        *cached = Some(Cached {
            key,
            bootstrap: bootstrap.clone(),
            expires_at: Instant::now() + ttl.saturating_sub(TURN_REFRESH_MARGIN).max(Duration::from_secs(30)),
        });
        Ok(bootstrap)
    }
}

fn cache_key(data: &Value) -> Result<String> {
    let token = data
        .get("access_token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let group = group_id(data)?;
    if token.is_empty() {
        return Err(Error::Provider("provider_data.max.access_token is required".into()));
    }
    Ok(format!("{group}\u{0}{token}"))
}

/// The bound group. Accepts the canonical `-<digits>` form and the
/// `https://web.max.ru/-<digits>` address returned by `--max_connect`.
pub fn group_id(data: &Value) -> Result<String> {
    let raw = data
        .get("group_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let raw = raw
        .strip_prefix("https://web.max.ru/")
        .unwrap_or(raw)
        .trim_end_matches('/');
    let digits = raw.strip_prefix('-').unwrap_or("");
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) || digits.len() > 19 {
        return Err(Error::Provider(
            "provider_data.max.group_id must look like -80425095163241".into(),
        ));
    }
    Ok(format!("-{digits}"))
}

fn web_user_agent(data: &Value) -> Value {
    let agent = data.get("user_agent").cloned().unwrap_or(Value::Null);
    let string = |key: &str, fallback: &str| {
        agent
            .get(key)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .unwrap_or(fallback)
            .to_owned()
    };
    json!({
        "deviceType": "WEB",
        "pushDeviceType": "WEBPUSH",
        "appVersion": string("appVersion", WEB_APP_VERSION),
        "deviceName": string("deviceName", "Chrome"),
        "osVersion": string("osVersion", "Windows"),
        "locale": string("locale", "ru"),
        "deviceLocale": string("deviceLocale", "ru"),
        "screen": string("screen", "1920x1080 1.0x"),
        "timezone": string("timezone", "Europe/Moscow"),
        "headerUserAgent": string("headerUserAgent", DEFAULT_UA),
        "isPwa": false,
    })
}

fn device_id(data: &Value) -> String {
    data.get("device_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= 128)
        .map(str::to_owned)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string())
}

#[async_trait]
impl Provider for MaxProvider {
    async fn bootstrap(&self, data: &Value) -> Result<ProviderBootstrap> {
        let access_token = data
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .ok_or_else(|| Error::Provider("provider_data.max.access_token is required".into()))?
            .to_owned();
        let group_id = group_id(data)?;
        let user_agent = web_user_agent(data);
        let http = crate::egress::configure_http(reqwest::Client::builder())
            .timeout(Duration::from_secs(25))
            .user_agent(
                user_agent
                    .get("headerUserAgent")
                    .and_then(Value::as_str)
                    .unwrap_or(DEFAULT_UA),
            )
            .build()
            .map_err(|_| Error::Provider("MAX HTTP client initialization failed".into()))?;

        let call_token = max_call_token(&access_token, &device_id(data), &user_agent).await?;
        let calls = CallsSession::login(&http, &call_token).await?;
        let conversation_id = calls.start_group_call(&group_id).await?;
        let (turn, stun_urls, endpoint) = calls.conversation_params(&conversation_id).await?;
        if turn.is_empty() {
            return Err(Error::Provider(
                "MAX call did not provide usable UDP TURN credentials".into(),
            ));
        }
        Ok(ProviderBootstrap {
            turn,
            stun_urls,
            signalling: json!({
                "provider": "max",
                "group_id": group_id,
                "conversation_id": conversation_id,
                "webrtc_endpoint": endpoint,
            }),
        })
    }

    async fn connect_native(&self, _data: &Value) -> Result<Option<std::sync::Arc<dyn crate::transport::DatagramPath>>> {
        Ok(None)
    }

    async fn cleanup(&self, _data: &Value, _bootstrap: &ProviderBootstrap) -> Result<()> {
        // The call belongs to the user's own group: it must stay alive for the
        // account, so nothing is hung up here.
        Ok(())
    }
}

/// MAX application session over the web WebSocket. Frames are the JSON envelope
/// the web client itself uses (`ver`/`cmd`/`seq`/`opcode`/`payload`).
struct WsSession {
    socket: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    seq: u16,
}

impl WsSession {
    async fn connect(user_agent: &Value) -> Result<Self> {
        let agent = user_agent
            .get("headerUserAgent")
            .and_then(Value::as_str)
            .unwrap_or(DEFAULT_UA);
        let mut last_error = None;
        for url in [MAX_WS_URL, MAX_WS_FALLBACK] {
            let mut request = match url.into_client_request() {
                Ok(request) => request,
                Err(error) => {
                    last_error = Some(format!("invalid MAX WebSocket URL: {error}"));
                    continue;
                }
            };
            let headers = request.headers_mut();
            headers.insert(
                "Origin",
                MAX_WEB_ORIGIN.parse().map_err(|_| Error::Provider("bad MAX origin".into()))?,
            );
            headers.insert(
                "User-Agent",
                agent
                    .parse()
                    .map_err(|_| Error::Provider("bad MAX user agent".into()))?,
            );
            match tokio::time::timeout(Duration::from_secs(15), connect_async(request)).await {
                Ok(Ok((socket, _))) => return Ok(Self { socket, seq: 0 }),
                Ok(Err(error)) => last_error = Some(error.to_string()),
                Err(_) => last_error = Some("MAX WebSocket connection timed out".into()),
            }
        }
        Err(Error::Provider(format!(
            "MAX WebSocket is unreachable: {}",
            last_error.unwrap_or_else(|| "unknown error".into())
        )))
    }

    async fn request(&mut self, opcode: u16, payload: Value) -> Result<Value> {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        let frame = json!({"ver": 11, "cmd": 0, "seq": seq, "opcode": opcode, "payload": payload});
        self.socket
            .send(Message::Text(frame.to_string().into()))
            .await
            .map_err(|_| Error::Provider("MAX WebSocket send failed".into()))?;
        let deadline = Instant::now() + MAX_WS_TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::Provider(format!(
                    "MAX opcode {opcode} response timed out"
                )));
            }
            let message = match tokio::time::timeout(remaining, self.socket.next()).await {
                Ok(Some(Ok(message))) => message,
                Ok(Some(Err(_))) => {
                    return Err(Error::Provider("MAX WebSocket closed".into()))
                }
                Ok(None) => return Err(Error::Provider("MAX WebSocket closed".into())),
                Err(_) => {
                    return Err(Error::Provider(format!(
                        "MAX opcode {opcode} response timed out"
                    )))
                }
            };
            let text = match message {
                Message::Text(text) => text.to_string(),
                Message::Binary(bytes) => match String::from_utf8(bytes.to_vec()) {
                    Ok(text) => text,
                    Err(_) => continue,
                },
                Message::Close(_) => return Err(Error::Provider("MAX WebSocket closed".into())),
                _ => continue,
            };
            let Ok(reply) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            if reply.get("opcode").and_then(Value::as_u64) != Some(u64::from(opcode)) {
                continue;
            }
            if reply.get("seq").and_then(Value::as_u64) != Some(u64::from(seq)) {
                continue;
            }
            return match reply.get("cmd").and_then(Value::as_u64) {
                Some(1) => Ok(reply.get("payload").cloned().unwrap_or(Value::Null)),
                Some(3) => {
                    let name = reply
                        .pointer("/payload/error")
                        .and_then(Value::as_str)
                        .unwrap_or("request refused");
                    Err(Error::Provider(format!(
                        "MAX refused opcode {opcode}: {name}"
                    )))
                }
                _ => Err(Error::Provider(format!(
                    "MAX opcode {opcode} returned an unknown response"
                ))),
            };
        }
    }
}

async fn max_call_token(access_token: &str, device_id: &str, user_agent: &Value) -> Result<String> {
    let mut session = WsSession::connect(user_agent).await?;
    session
        .request(
            OP_SESSION_INIT,
            json!({
                "deviceId": device_id,
                "clientSessionId": now_millis(),
                "userAgent": user_agent,
            }),
        )
        .await?;
    let login = session
        .request(
            OP_LOGIN,
            json!({
                "token": access_token,
                "interactive": true,
                "chatsCount": 0,
                "chatsSync": 0,
                "contactsSync": 0,
                "presenceSync": 0,
                "draftsSync": 0,
            }),
        )
        .await?;
    if login.pointer("/profile/contact/id").is_none() && login.get("token").is_none() {
        return Err(Error::Provider(
            "MAX login did not confirm the bound account".into(),
        ));
    }
    let token = session.request(OP_CALL_TOKEN, json!({})).await?;
    let token = token
        .get("token")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Error::Provider("MAX did not return a call token".into()))?;
    Ok(token.to_owned())
}

/// Authenticated Calls session for the bound MAX account.
struct CallsSession {
    http: reqwest::Client,
    session_key: String,
}

impl CallsSession {
    async fn login(http: &reqwest::Client, call_token: &str) -> Result<Self> {
        let session_data = json!({
            "auth_token": call_token,
            "client_type": "SDK_JS",
            "client_version": CALLS_CLIENT_VERSION,
            "device_id": uuid::Uuid::new_v4().to_string(),
            "version": 3,
        })
        .to_string();
        let response = calls_api(
            http,
            vec![
                ("method", "auth.anonymLogin".to_owned()),
                ("session_data", session_data),
            ],
        )
        .await?;
        let session_key = response
            .get("session_key")
            .or_else(|| response.get("sessionKey"))
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| Error::Provider("MAX call authentication failed".into()))?;
        Ok(Self {
            http: http.clone(),
            session_key: session_key.to_owned(),
        })
    }

    /// Start (or rejoin) the call of the bound group and return its id.
    async fn start_group_call(&self, group_id: &str) -> Result<String> {
        let conversation_id = uuid::Uuid::new_v4().to_string();
        let payload = json!({"is_video": false, "chat_id": group_id}).to_string();
        let response = calls_api(
            &self.http,
            vec![
                ("method", "vchat.startConversation".to_owned()),
                ("conversationId", conversation_id.clone()),
                ("isVideo", "false".to_owned()),
                ("protocolVersion", CALLS_PROTOCOL_VERSION.to_owned()),
                ("session_key", self.session_key.clone()),
                ("payload", payload),
            ],
        )
        .await?;
        let returned = ["id", "conversationId"]
            .into_iter()
            .filter_map(|key| response.get(key).and_then(Value::as_str))
            .find(|value| is_uuid(value));
        let conversation_id = returned.map(str::to_owned).unwrap_or(conversation_id);
        // Joining is best effort: MAX refuses a second join for the account that
        // already owns the call, and the ICE assignment below is still valid.
        let _ = calls_api(
            &self.http,
            vec![
                ("method", "vchat.joinConversation".to_owned()),
                ("conversationId", conversation_id.clone()),
                ("session_key", self.session_key.clone()),
                ("isVideo", "false".to_owned()),
                ("payload", json!({"is_video": false}).to_string()),
            ],
        )
        .await;
        Ok(conversation_id)
    }

    async fn conversation_params(
        &self,
        conversation_id: &str,
    ) -> Result<(Vec<TurnCredentials>, Vec<String>, Option<String>)> {
        let response = calls_api(
            &self.http,
            vec![
                ("method", "vchat.getConversationParams".to_owned()),
                ("conversationId", conversation_id.to_owned()),
                ("session_key", self.session_key.clone()),
            ],
        )
        .await?;
        let response = response.get("response").cloned().unwrap_or(response);
        let turn = parse_turn(&response);
        let stun = parse_stun(&response);
        let endpoint = response
            .get("endpoint")
            .and_then(Value::as_str)
            .map(str::to_owned);
        Ok((turn, stun, endpoint))
    }
}

async fn calls_api(http: &reqwest::Client, fields: Vec<(&str, String)>) -> Result<Value> {
    let mut form = vec![
        ("format", "JSON".to_owned()),
        ("application_key", CALLS_APPLICATION_KEY.to_owned()),
    ];
    form.extend(fields);
    let response = http
        .post(CALLS_API_URL)
        .header("Origin", MAX_WEB_ORIGIN)
        .header("Referer", format!("{MAX_WEB_ORIGIN}/"))
        .header("Accept", "*/*")
        .form(&form)
        .send()
        .await
        .map_err(|_| Error::Provider("MAX calls API request failed".into()))?;
    if !response.status().is_success() {
        return Err(Error::Provider(format!(
            "MAX calls API returned HTTP {}",
            response.status().as_u16()
        )));
    }
    let value = response
        .json::<Value>()
        .await
        .map_err(|_| Error::Provider("MAX calls API returned invalid JSON".into()))?;
    if let Some(code) = value.get("error_code").and_then(Value::as_i64) {
        if code != 0 {
            let message = value
                .get("error_msg")
                .and_then(Value::as_str)
                .unwrap_or("unknown error");
            return Err(Error::Provider(format!(
                "MAX calls API rejected the request ({code} {message})"
            )));
        }
    }
    Ok(value)
}

fn parse_turn(response: &Value) -> Vec<TurnCredentials> {
    let mut servers = Vec::new();
    if let Some(server) = response.get("turn_server") {
        servers.push(server.clone());
    }
    for key in ["turn_servers", "iceServers", "ice_servers"] {
        if let Some(list) = response.get(key).and_then(Value::as_array) {
            servers.extend(list.iter().cloned());
        }
    }
    let mut turn = Vec::new();
    for server in servers {
        let urls = json_string_list(server.get("urls").or(Some(&server)))
            .into_iter()
            .filter(|url| is_udp_turn_url(url))
            .collect::<Vec<_>>();
        let username = server
            .get("username")
            .or_else(|| server.get("user"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let password = server
            .get("credential")
            .or_else(|| server.get("password"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if urls.is_empty() || username.is_empty() || password.is_empty() {
            continue;
        }
        turn.push(TurnCredentials {
            urls,
            username: username.to_owned(),
            password: password.to_owned(),
        });
    }
    turn
}

fn parse_stun(response: &Value) -> Vec<String> {
    let mut urls = Vec::new();
    if let Some(server) = response.get("stun_server") {
        urls.extend(json_string_list(server.get("urls").or(Some(server))));
    }
    for key in ["stun_servers", "iceServers", "ice_servers"] {
        if let Some(list) = response.get(key).and_then(Value::as_array) {
            for server in list {
                urls.extend(json_string_list(server.get("urls").or(Some(server))));
            }
        }
    }
    urls.retain(|url| url.starts_with("stun:"));
    urls.sort();
    urls.dedup();
    urls
}

fn is_udp_turn_url(url: &str) -> bool {
    url.starts_with("turn:") && !url.to_ascii_lowercase().contains("transport=tcp")
}

fn json_string_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(value)) if !value.is_empty() => value
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .collect(),
        Some(Value::Array(values)) => values
            .iter()
            .filter_map(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value
            .chars()
            .enumerate()
            .all(|(index, ch)| match index {
                8 | 13 | 18 | 23 => ch == '-',
                _ => ch.is_ascii_hexdigit(),
            })
}

/// TURN usernames are `<unix-seconds>:<session>`, so the assignment's remaining
/// lifetime is known without any extra request.
fn turn_ttl(bootstrap: &ProviderBootstrap) -> Option<Duration> {
    let username = bootstrap.turn.first()?.username.as_str();
    let stamp: i64 = username.split(':').next()?.parse().ok()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    if stamp <= now {
        return None;
    }
    Some(Duration::from_secs((stamp - now) as u64))
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_id_accepts_urls_and_bare_ids() {
        assert_eq!(
            group_id(&json!({"group_id": "-80425095163241"})).unwrap(),
            "-80425095163241"
        );
        assert_eq!(
            group_id(&json!({"group_id": "https://web.max.ru/-80425095163241"})).unwrap(),
            "-80425095163241"
        );
        assert!(group_id(&json!({"group_id": "80425095163241"})).is_err());
        assert!(group_id(&json!({})).is_err());
    }

    #[test]
    fn turn_parser_keeps_only_udp_turn_urls() {
        let response = json!({
            "turn_server": {
                "urls": [
                    "turn:relay.example.net:3478?transport=udp",
                    "turn:relay.example.net:3478?transport=tcp",
                    "turns:relay.example.net:5349?transport=tcp"
                ],
                "username": format!("{}:user", now_millis() / 1000 + 600),
                "credential": "secret"
            }
        });
        let turn = parse_turn(&response);
        assert_eq!(turn.len(), 1);
        assert_eq!(turn[0].urls.len(), 1);
        assert!(turn[0].urls[0].starts_with("turn:"));
        let bootstrap = ProviderBootstrap {
            turn,
            stun_urls: Vec::new(),
            signalling: Value::Null,
        };
        assert!(turn_ttl(&bootstrap).is_some());
    }

    #[test]
    fn stun_parser_reads_ice_server_lists() {
        let response = json!({
            "iceServers": [
                {"urls": ["stun:stun.example.net:3478"]},
                {"urls": "turn:relay.example.net:3478?transport=udp", "username": "u", "credential": "c"}
            ]
        });
        assert_eq!(
            parse_stun(&response),
            vec!["stun:stun.example.net:3478".to_owned()]
        );
        assert_eq!(parse_turn(&response).len(), 1);
    }
}
