//! MAX transport provider.
//!
//! The transport reuses a real MAX account session instead of impersonating the
//! mobile application:
//!
//! 1. `--max_connect` (desktop) or the LaLune WebView (phones) logs the user in
//!    and records only the group that will carry the call.
//! 2. While the tunnel runs, that same logged-in page stays open (headless
//!    browser or a hidden WebView) and supplies the call: its own application
//!    socket, the call token and the ICE/TURN assignment. No account secret is
//!    read by this provider, stored in a config or sent to the server.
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
use serde_json::{json, Value};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

/// MAX hands out short-lived TURN credentials. A cached generation is reused
/// until shortly before the timestamp embedded in its username expires.
const TURN_REFRESH_MARGIN: Duration = Duration::from_secs(90);

// MAX web application opcodes.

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
    /// Kept so a refresh reuses the page instead of restarting the browser.
    browser: Option<crate::providers::max_browser::Browser>,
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
        let reused = cached.take().and_then(|entry| entry.browser);
        if let Some(browser) = reused {
            crate::providers::max_browser::store_current(browser);
        }
        let bootstrap = MaxProvider.bootstrap(data).await?;
        let ttl = turn_ttl(&bootstrap).unwrap_or(Duration::from_secs(240));
        let browser = crate::providers::max_browser::take_current();
        *cached = Some(Cached {
            key,
            bootstrap: bootstrap.clone(),
            expires_at: Instant::now()
                + ttl
                    .saturating_sub(TURN_REFRESH_MARGIN)
                    .max(Duration::from_secs(30)),
            browser,
        });
        Ok(bootstrap)
    }
}

fn cache_key(data: &Value) -> Result<String> {
    group_id(&resolved(data)?)
}

/// `provider_data.max` completed with the group bound on this device.
///
/// The MAX session is the one open in the browser/WebView, so there is nothing
/// secret to resolve here: the config may name the group, and otherwise the
/// binding written by `--max_connect` (or the phone app) supplies it.
pub fn resolved(data: &Value) -> Result<Value> {
    let mut merged = data.as_object().cloned().unwrap_or_default();
    let missing_group = merged
        .get("group_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default()
        .is_empty();
    if missing_group {
        if let Some(group) = local_binding().and_then(|binding| binding.get("group_id").cloned()) {
            merged.insert("group_id".into(), group);
        }
    }
    group_id(&Value::Object(merged.clone())).map_err(|_| {
        Error::Provider("MAX не привязан: нажмите «Привязать» в настройках ToTS".into())
    })?;
    Ok(Value::Object(merged))
}

/// The account binding written by `--max_connect` or the phone app.
fn local_binding() -> Option<Value> {
    let path = std::env::var_os("TOTS_MAX_BINDING")
        .filter(|value| !value.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            let home = std::env::var_os(if cfg!(windows) { "APPDATA" } else { "HOME" })?;
            let base = std::path::PathBuf::from(home);
            let base = if cfg!(target_os = "macos") {
                base.join("Library/Application Support")
            } else {
                base
            };
            Some(base.join(".la-lune").join("max-binding.json"))
        })?;
    let raw = std::fs::read(path).ok()?;
    serde_json::from_slice(&raw).ok()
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

#[async_trait]
impl Provider for MaxProvider {
    async fn bootstrap(&self, data: &Value) -> Result<ProviderBootstrap> {
        let data = resolved(data)?;
        let group_id = group_id(&data)?;
        // The page owns the only MAX socket this account may have, so the
        // assignment is produced there and only the TURN data crosses over.
        let assignments = assignments(&data).await?;
        let conversation_id = assignments[0].conversation_id.clone();
        let stun_urls = assignments[0].stun.clone();
        let turn = assignments
            .into_iter()
            .map(|assignment| TurnCredentials {
                urls: assignment.urls,
                username: assignment.username,
                password: assignment.password,
                ca_pem: None,
            })
            .collect();
        Ok(ProviderBootstrap {
            turn,
            stun_urls,
            signalling: json!({
                "provider": "max",
                "group_id": group_id,
                "conversation_id": conversation_id,
            }),
            ..ProviderBootstrap::default()
        })
    }

    async fn connect_native(
        &self,
        _data: &Value,
    ) -> Result<Option<std::sync::Arc<dyn crate::transport::DatagramPath>>> {
        Ok(None)
    }

    async fn cleanup(&self, _data: &Value, _bootstrap: &ProviderBootstrap) -> Result<()> {
        // The call belongs to the user's own group: it must stay alive for the
        // account, so nothing is hung up here.
        Ok(())
    }
}

/// TURN assignment from the page, or from the file the phone WebView writes.
async fn assignments(data: &Value) -> Result<Vec<crate::providers::max_browser::Assignment>> {
    let group = group_id(data)?;
    let file = turn_file();
    if cfg!(target_os = "android") {
        let path =
            file.ok_or_else(|| Error::Provider("Android MAX TURN file is missing".into()))?;
        // VpnService starts the core while the app opens its authenticated WebView.
        // Keep this shared bootstrap pending until the WebView publishes credentials.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
        loop {
            if let Some(assignment) = read_assignments(&path, &group, true).await {
                return Ok(assignment);
            }
            if tokio::time::Instant::now() >= deadline {
                return read_assignments(&path, &group, false).await.ok_or_else(|| {
                    Error::Provider(
                        "MAX TURN assignment is not ready in the Android WebView".into(),
                    )
                });
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
    if let Some(file) = file {
        if let Some(assignment) = read_assignments(&file, &group, false).await {
            return Ok(assignment);
        }
    }
    let profile = profile_dir()?;
    let browser = crate::providers::max_browser::Browser::open(
        &profile,
        &format!("https://web.max.ru/{group}"),
    )
    .await?;
    Ok(vec![browser.assignment(&group).await?])
}

/// `max-turn.json` written by the phone app: the hidden WebView runs the same
/// page script and the core only reads its result.
fn turn_file() -> Option<std::path::PathBuf> {
    if let Some(path) = std::env::var_os("TOTS_MAX_TURN_FILE").filter(|value| !value.is_empty()) {
        return Some(std::path::PathBuf::from(path));
    }
    let home = std::env::var_os(if cfg!(windows) { "APPDATA" } else { "HOME" })?;
    let base = std::path::PathBuf::from(home);
    let base = if cfg!(target_os = "macos") {
        base.join("Library/Application Support")
    } else {
        base
    };
    Some(base.join(".la-lune").join("max-turn.json"))
}

async fn read_assignments(
    path: &std::path::Path,
    group: &str,
    require_collection: bool,
) -> Option<Vec<crate::providers::max_browser::Assignment>> {
    let raw = tokio::fs::read(path).await.ok()?;
    let value: Value = serde_json::from_slice(&raw).ok()?;
    if value.get("group_id").and_then(Value::as_str) != Some(group) {
        return None;
    }
    if let Some(entries) = value.get("assignments").and_then(Value::as_array) {
        let assignments: Vec<_> = entries.iter().filter_map(parse_assignment).collect();
        return (!assignments.is_empty()).then_some(assignments);
    }
    if require_collection {
        return None;
    }
    Some(vec![parse_assignment(&value)?])
}

fn parse_assignment(value: &Value) -> Option<crate::providers::max_browser::Assignment> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    if value.get("expires_at").and_then(Value::as_i64).unwrap_or(0) <= now + 60 {
        return None;
    }
    let urls = value
        .get("urls")
        .and_then(Value::as_array)?
        .iter()
        .filter_map(Value::as_str)
        .filter(|url| is_udp_turn_url(url))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let username = value.get("username").and_then(Value::as_str)?.to_owned();
    let password = value.get("password").and_then(Value::as_str)?.to_owned();
    if urls.is_empty() || username.is_empty() || password.is_empty() {
        return None;
    }
    Some(crate::providers::max_browser::Assignment {
        username,
        password,
        urls,
        stun: value
            .get("stun")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        conversation_id: value
            .get("conversation_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

fn profile_dir() -> Result<std::path::PathBuf> {
    if let Some(path) = std::env::var_os("TOTS_MAX_PROFILE").filter(|value| !value.is_empty()) {
        return Ok(std::path::PathBuf::from(path));
    }
    let home_var = if cfg!(windows) { "APPDATA" } else { "HOME" };
    let home = std::env::var_os(home_var)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Error::Provider("cannot locate the MAX browser profile".into()))?;
    let base = std::path::PathBuf::from(home);
    let base = if cfg!(target_os = "macos") {
        base.join("Library/Application Support")
    } else {
        base
    };
    Ok(base.join(".la-lune").join("max-browser"))
}

/// Try each grant before falling back to another provider. A quota refusal
/// for one grant leaves the other grants in the same MAX call available.
pub async fn connect_worker(
    bootstrap: &ProviderBootstrap,
    peer: std::net::SocketAddr,
) -> Result<crate::transport::turn::TurnUdpPath> {
    let mut last_error = Error::Provider("MAX supplied no TURN assignment".into());
    for credentials in &bootstrap.turn {
        match crate::transport::turn::TurnUdpPath::connect_issued(credentials, peer).await {
            Ok(path) => return Ok(path),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

fn is_udp_turn_url(url: &str) -> bool {
    url.starts_with("turn:") && !url.to_ascii_lowercase().contains("transport=tcp")
}

/// TURN usernames are `<unix-seconds>:<session>`, so the assignment's remaining
/// lifetime is known without any extra request.
fn turn_ttl(bootstrap: &ProviderBootstrap) -> Option<Duration> {
    let stamp = bootstrap
        .turn
        .iter()
        .filter_map(|entry| entry.username.split(':').next()?.parse::<i64>().ok())
        .min()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    if stamp <= now {
        return None;
    }
    Some(Duration::from_secs((stamp - now) as u64))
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
    fn assignment_keeps_only_udp_turn_urls() {
        let value = json!({
            "ok": true,
            "conversation_id": "11111111-1111-4111-8111-111111111111",
            "username": format!("{}:user", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 600),
            "password": "secret",
            "urls": [
                "turn:relay.example.net:3478?transport=udp",
                "turn:relay.example.net:3478?transport=tcp",
                "turns:relay.example.net:5349?transport=tcp"
            ],
            "stun": ["stun:relay.example.net:3478"]
        });
        let assignment = crate::providers::max_browser::Assignment::parse(&value).unwrap();
        assert_eq!(assignment.urls.len(), 1);
        assert!(assignment.urls[0].starts_with("turn:"));
        assert_eq!(assignment.stun.len(), 1);
        let bootstrap = ProviderBootstrap {
            turn: vec![TurnCredentials {
                urls: assignment.urls.clone(),
                username: assignment.username.clone(),
                password: assignment.password.clone(),
                ca_pem: None,
            }],
            stun_urls: assignment.stun.clone(),
            signalling: Value::Null,
            ..ProviderBootstrap::default()
        };
        assert!(turn_ttl(&bootstrap).is_some());
    }

    #[test]
    fn assignment_reports_the_refused_stage() {
        let value = json!({"ok": false, "stage": "turn"});
        let error = crate::providers::max_browser::Assignment::parse(&value).unwrap_err();
        assert!(error.to_string().contains("turn"));
        let value = json!({"ok": true, "username": "u", "password": "p", "urls": []});
        assert!(crate::providers::max_browser::Assignment::parse(&value).is_err());
    }
}
