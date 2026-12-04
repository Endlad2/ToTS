//! `tots-client --max_connect`: bind a MAX account and group without any
//! protocol re-implementation.
//!
//! The MAX web client is opened in the user's ordinary browser with a
//! persistent profile, the user logs in and opens the group that will carry
//! the tunnel, and the page itself is asked for the session values. Nothing is
//! scraped from network captures and no MAX protocol library is used: the
//! values come from `localStorage` of the very page that MAX served, exactly
//! like the LaLune MAX extractor does.
//!
//! The browser is driven through the DevTools protocol, so the same code path
//! works on Windows, macOS and Linux and needs no Python, .NET or Playwright
//! installation. Phones use their own WebView bridge in the LaLune app.

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    process::{Child, Command},
    time::{sleep, timeout, Instant},
};
use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
};

const MAX_URL: &str = "https://web.max.ru/";
const BINDING_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// The page address is re-checked every two seconds, which is what the user
/// sees as "open the group and it binds".
const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Same shape LaLune persists and injects into `provider_data.max`.
#[derive(Debug)]
pub struct Binding {
    pub group_url: String,
    pub group_id: String,
    pub access_token: String,
    pub device_id: String,
    pub user_agent: Value,
}

impl Binding {
    /// Reuse the session recorded by the previous run. The browser profile keeps
    /// the MAX login itself, so a saved binding means the picker can reopen the
    /// bound group immediately instead of asking for the account again.
    pub fn load(path: &Path) -> Option<Self> {
        let raw = std::fs::read(path).ok()?;
        let value: Value = serde_json::from_slice(&raw).ok()?;
        let text = |key: &str| {
            value
                .get(key)
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        };
        let group_url = text("group_url")?;
        let group_id = group_id_from_url(&group_url)?;
        Some(Self {
            group_url,
            group_id,
            access_token: text("access_token")?,
            device_id: text("device_id")?,
            user_agent: value.get("user_agent").cloned().unwrap_or(Value::Null),
        })
    }

    /// Persist the binding so LaLune can inject it into `provider_data.max` and
    /// so the next `--max_connect` reuses the same account session.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let temporary = path.with_extension(format!("json.{}", std::process::id()));
        std::fs::write(&temporary, serde_json::to_vec_pretty(&self.to_json())?)
            .with_context(|| format!("write {}", temporary.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&temporary, path)
            .with_context(|| format!("publish {}", path.display()))?;
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        json!({
            "group_url": self.group_url,
            "group_id": self.group_id,
            "access_token": self.access_token,
            "device_id": self.device_id,
            "user_agent": self.user_agent,
        })
    }
}

/// Page-side probe. Reads the MAX web session from `localStorage` and reports
/// the current address, so the group is only accepted once MAX itself has
/// stored a usable token for the logged-in account.
const PROBE: &str = r#"(() => {
    const url = location.href;
    let auth = null;
    try { auth = JSON.parse(localStorage.getItem('__oneme_auth') || 'null'); } catch (e) { auth = null; }
    const token = auth && typeof auth.token === 'string' ? auth.token : null;
    const parse = value => { try { return JSON.parse(value); } catch (e) { return value; } };
    const fields = value => value && typeof value === 'object'
        ? [value.deviceId, value.device_id, value.deviceID, value.device && value.device.id]
        : [];
    const candidates = [...fields(auth)];
    const keys = ['__oneme_device_id', '__oneme_deviceId', 'oneme_device_id', 'deviceId', 'device_id', 'deviceID'];
    for (const key of keys) {
        const value = parse(localStorage.getItem(key));
        candidates.push(value, ...fields(value));
    }
    for (const key of Object.keys(localStorage)) {
        if (key.startsWith('__oneme_')) candidates.push(...fields(parse(localStorage.getItem(key))));
    }
    const device = candidates.find(value => typeof value === 'string' && /^[^\s]{4,128}$/.test(value)) || null;
    return {
        url,
        token,
        device,
        agent: navigator.userAgent,
        locale: navigator.language,
        screen: screen.width + 'x' + screen.height + ' ' + devicePixelRatio + 'x',
        zone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    };
})()"#;

/// Accept only the canonical group address `https://web.max.ru/-<digits>`.
pub fn group_id_from_url(url: &str) -> Option<String> {
    let url = url.trim().trim_end_matches('/');
    let rest = url.strip_prefix("https://web.max.ru/-")?;
    if rest.is_empty() || !rest.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some(format!("-{rest}"))
}

pub async fn run() -> Result<()> {
    let profile = profile_dir()?;
    std::fs::create_dir_all(&profile)
        .with_context(|| format!("create MAX browser profile {}", profile.display()))?;
    let browser = Browser::locate()?;
    let binding_path = binding_path()?;
    let previous = Binding::load(&binding_path);
    match &previous {
        Some(binding) => eprintln!(
            "Прошлая привязка {} сохранена: вход в MAX уже выполнен. \
             Откройте другую группу, чтобы изменить привязку, или закройте окно, чтобы оставить текущую.",
            binding.group_id
        ),
        None => eprintln!(
            "Открываю MAX в браузере. Войдите в аккаунт и откройте группу для звонка \
             (адрес должен выглядеть как https://web.max.ru/-80425095163241)."
        ),
    }
    let start_url = previous
        .as_ref()
        .map(|binding| binding.group_url.as_str())
        .unwrap_or(MAX_URL);
    // A leftover DevToolsActivePort would point at a browser that already exited.
    let _ = std::fs::remove_file(profile.join("DevToolsActivePort"));
    let mut child = browser.launch(&profile, start_url)?;
    let result = wait_for_binding(&mut child, &profile).await;
    // Closing through DevTools lets the browser flush the persistent profile,
    // so the login survives the next `--max_connect` run.
    if let Some(port) = published_port(&profile).await {
        close_browser(port).await;
    }
    match timeout(Duration::from_secs(10), child.wait()).await {
        Ok(Ok(_)) => {}
        _ => {
            let _ = child.start_kill();
            let _ = child.wait().await;
        }
    }
    let binding = result?;
    binding.save(&binding_path)?;
    println!("{}", binding.to_json());
    Ok(())
}

/// `~/.la-lune/max-binding.json`; `TOTS_MAX_BINDING` overrides it for tests and
/// for LaLune installations that keep their data elsewhere.
fn binding_path() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("TOTS_MAX_BINDING").filter(|value| !value.is_empty()) {
        return Ok(PathBuf::from(path));
    }
    let home_var = if cfg!(windows) { "APPDATA" } else { "HOME" };
    let home = std::env::var_os(home_var)
        .filter(|value| !value.is_empty())
        .context("Cannot locate the user directory for the MAX binding")?;
    let base = PathBuf::from(home);
    let base = if cfg!(target_os = "macos") {
        base.join("Library/Application Support")
    } else {
        base
    };
    Ok(base.join(".la-lune").join("max-binding.json"))
}

fn profile_dir() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("TOTS_MAX_PROFILE").filter(|value| !value.is_empty()) {
        return Ok(PathBuf::from(path));
    }
    let home_var = if cfg!(windows) { "APPDATA" } else { "HOME" };
    let home = std::env::var_os(home_var)
        .filter(|value| !value.is_empty())
        .context("Cannot locate the user directory for the MAX browser profile")?;
    let base = PathBuf::from(home);
    let base = if cfg!(target_os = "macos") {
        base.join("Library/Application Support")
    } else {
        base
    };
    Ok(base.join(".la-lune").join("max-browser"))
}

struct Browser {
    path: PathBuf,
}

impl Browser {
    fn locate() -> Result<Self> {
        if let Some(path) = std::env::var_os("TOTS_MAX_BROWSER") {
            let path = PathBuf::from(path);
            if path.is_file() {
                return Ok(Self { path });
            }
        }
        for path in candidates() {
            if path.is_file() {
                return Ok(Self { path });
            }
        }
        bail!(
            "Cannot find Google Chrome, Chromium or Microsoft Edge for MAX binding. \
             Install one of them or set TOTS_MAX_BROWSER to its executable."
        )
    }

    fn launch(&self, profile: &Path, start_url: &str) -> Result<Child> {
        let mut command = Command::new(&self.path);
        command
            // Port 0 makes Chrome publish the real port in DevToolsActivePort, so
            // a second run can attach to an already-open window that uses this
            // profile instead of failing on the profile lock.
            .arg("--remote-debugging-port=0")
            .arg(format!("--user-data-dir={}", profile.display()))
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--disable-blink-features=AutomationControlled")
            .arg("--disable-features=Translate")
            .arg(start_url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(target_os = "macos")]
        command.arg("--use-mock-keychain");
        command
            .spawn()
            .with_context(|| format!("Cannot start {} for MAX binding", self.path.display()))
    }
}

fn candidates() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if cfg!(windows) {
        for base in [
            std::env::var_os("PROGRAMFILES"),
            std::env::var_os("PROGRAMFILES(X86)"),
            std::env::var_os("LOCALAPPDATA"),
        ]
        .into_iter()
        .flatten()
        {
            let base = PathBuf::from(base);
            paths.push(base.join("Google/Chrome/Application/chrome.exe"));
            paths.push(base.join("Chromium/Application/chrome.exe"));
            paths.push(base.join("Microsoft/Edge/Application/msedge.exe"));
        }
    } else if cfg!(target_os = "macos") {
        for bundle in [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ] {
            paths.push(PathBuf::from(bundle));
        }
    } else {
        for name in [
            "google-chrome",
            "google-chrome-stable",
            "chromium",
            "chromium-browser",
            "microsoft-edge",
            "brave-browser",
        ] {
            for dir in ["/usr/bin", "/usr/local/bin", "/snap/bin", "/opt/google/chrome"] {
                paths.push(PathBuf::from(dir).join(name));
            }
        }
    }
    paths
}

/// Port Chrome published for the profile it is running.
///
/// Chrome writes `DevToolsActivePort` into the user-data directory when it
/// starts with `--remote-debugging-port=0`. Reusing it means a second
/// `--max_connect` attaches to the window that already has the login instead of
/// fighting the profile lock.
async fn published_port(profile: &Path) -> Option<u16> {
    let raw = tokio::fs::read_to_string(profile.join("DevToolsActivePort")).await.ok()?;
    raw.lines().next()?.trim().parse().ok()
}

struct PageTarget {
    websocket: String,
    url: String,
}

async fn wait_for_binding(child: &mut Child, profile: &Path) -> Result<Binding> {
    let deadline = Instant::now() + BINDING_TIMEOUT;
    let mut port: Option<u16> = None;
    let mut stale_port = false;
    let mut exited_at: Option<Instant> = None;
    let mut page: Option<PageTarget> = None;
    let mut announced = false;
    let mut reported = false;
    let mut last_error: Option<String> = None;
    loop {
        if Instant::now() > deadline {
            bail!("MAX group selection timed out");
        }
        if child.try_wait()?.is_some() {
            // Chrome forwards to an already-running instance and exits. Keep
            // waiting as long as that instance publishes a usable port.
            exited_at.get_or_insert_with(Instant::now);
        }
        if port.is_none() {
            port = match published_port(profile).await {
                Some(port) if list_targets(port).await.is_ok() => Some(port),
                _ => None,
            };
            if port.is_none()
                && exited_at.is_some_and(|at| at.elapsed() > Duration::from_secs(20))
            {
                bail!(
                    "MAX browser did not expose its debugging port. Close every Chrome window \
                     that uses the MAX profile and run the binding again."
                );
            }
        }
        if stale_port {
            stale_port = false;
            port = None;
            sleep(POLL_INTERVAL).await;
            continue;
        }
        let Some(port) = port else {
            sleep(POLL_INTERVAL).await;
            continue;
        };
        if page.is_none() {
            page = match list_targets(port).await {
                Ok(targets) => targets.into_iter().find(|target| {
                    target.url.starts_with("https://web.max.ru") || target.url == "about:blank"
                }),
                Err(error) => {
                    let reason = format!("target list: {error:#}");
                    if last_error.as_deref() != Some(reason.as_str()) {
                        eprintln!("MAX: {reason}");
                        last_error = Some(reason);
                    }
                    None
                }
            };
            // The port can disappear when Chrome restarts; look it up again.
            if page.is_none() && published_port(profile).await.is_none() {
                stale_port = true;
            }
        }
        if let Some(target) = &page {
            match probe(&target.websocket, &mut announced, &mut reported).await {
                Ok(Some(binding)) => return Ok(binding),
                Ok(None) => {}
                Err(error) => {
                    let reason = format!("{error:#}");
                    if last_error.as_deref() != Some(reason.as_str()) {
                        eprintln!("MAX: {reason}");
                        last_error = Some(reason);
                    }
                    // A closed DevTools socket means this target is gone; a
                    // freshly started browser publishes a different one.
                    page = None;
                }
            }
        }
        sleep(POLL_INTERVAL).await;
    }
}

async fn probe(websocket: &str, announced: &mut bool, report: &mut bool) -> Result<Option<Binding>> {
    let request = websocket.into_client_request()?;
    let (mut socket, _) = timeout(Duration::from_secs(5), connect_async(request))
        .await
        .context("connect to the MAX browser")??;
    let command = json!({
        "id": 1,
        "method": "Runtime.evaluate",
        "params": {"expression": PROBE, "returnByValue": true, "awaitPromise": false},
    });
    socket.send(Message::Text(command.to_string().into())).await?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let message = match timeout(deadline.saturating_duration_since(Instant::now()), socket.next()).await {
            Ok(Some(Ok(message))) => message,
            Ok(Some(Err(error))) => return Err(error.into()),
            Ok(None) => return Ok(None),
            Err(_) => return Ok(None),
        };
        let text = match message {
            Message::Text(text) => text.to_string(),
            _ => continue,
        };
        let Ok(reply) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        if reply.get("id").and_then(Value::as_u64) != Some(1) {
            continue;
        }
        let value = reply
            .pointer("/result/result/value")
            .cloned()
            .unwrap_or(Value::Null);
        if value.is_null() {
            if std::env::var_os("TOTS_MAX_DEBUG").is_some() {
                eprintln!("MAX debug: {}", reply.to_string().chars().take(400).collect::<String>());
            }
            return Ok(None);
        }
        let url = value.get("url").and_then(Value::as_str).unwrap_or_default();
        let token = value.get("token").and_then(Value::as_str).unwrap_or_default();
        let group_url = url.trim_end_matches('/');
        let Some(group_id) = group_id_from_url(group_url) else {
            if !*announced {
                *announced = true;
                eprintln!("Войдите в MAX и откройте группу для звонка.");
            }
            return Ok(None);
        };
        if token.is_empty() {
            if !*report {
                *report = true;
                eprintln!("Группа открыта, но MAX ещё не сохранил сессию аккаунта — ждём.");
            }
            return Ok(None);
        }
        let device = value.get("device").and_then(Value::as_str).unwrap_or_default();
        if device.is_empty() {
            if !*report {
                *report = true;
                eprintln!("MAX не отдал идентификатор устройства — ждём.");
            }
            return Ok(None);
        }
        let user_agent = json!({
            "deviceType": "WEB",
            "pushDeviceType": "WEBPUSH",
            "appVersion": "26.12.1",
            "deviceName": "Chrome",
            "osVersion": if cfg!(windows) { "Windows" } else if cfg!(target_os = "macos") { "macOS" } else { "Linux" },
            "locale": value.get("locale").and_then(Value::as_str).unwrap_or("ru"),
            "deviceLocale": value.get("locale").and_then(Value::as_str).unwrap_or("ru"),
            "screen": value.get("screen").and_then(Value::as_str).unwrap_or("1920x1080 1.0x"),
            "timezone": value.get("zone").and_then(Value::as_str).unwrap_or("Europe/Moscow"),
            "headerUserAgent": value.get("agent").and_then(Value::as_str).unwrap_or_default(),
            "isPwa": false,
        });
        return Ok(Some(Binding {
            group_url: group_url.to_owned(),
            group_id,
            access_token: token.to_owned(),
            device_id: device.to_owned(),
            user_agent,
        }));
    }
}

async fn list_targets(port: u16) -> Result<Vec<PageTarget>> {
    let body = http_get(port, "/json/list").await?;
    let targets: Value = serde_json::from_str(&body).context("parse MAX browser target list")?;
    let mut pages = Vec::new();
    for target in targets.as_array().into_iter().flatten() {
        if target.get("type").and_then(Value::as_str) != Some("page") {
            continue;
        }
        let (Some(websocket), Some(url)) = (
            target.get("webSocketDebuggerUrl").and_then(Value::as_str),
            target.get("url").and_then(Value::as_str),
        ) else {
            continue;
        };
        pages.push(PageTarget {
            websocket: websocket.to_owned(),
            url: url.to_owned(),
        });
    }
    Ok(pages)
}

async fn close_browser(port: u16) {
    let Ok(version) = http_get(port, "/json/version").await else {
        return;
    };
    let Ok(version) = serde_json::from_str::<Value>(&version) else {
        return;
    };
    let Some(websocket) = version.get("webSocketDebuggerUrl").and_then(Value::as_str) else {
        return;
    };
    let Ok(request) = websocket.into_client_request() else {
        return;
    };
    let Ok(Ok((mut socket, _))) = timeout(Duration::from_secs(3), connect_async(request)).await else {
        return;
    };
    let command = json!({"id": 1, "method": "Browser.close"});
    let _ = socket.send(Message::Text(command.to_string().into())).await;
    let _ = socket.close(None).await;
}

/// Minimal HTTP/1.1 GET for the browser's loopback DevTools endpoint.
///
/// The response is read by `Content-Length`/chunked framing instead of waiting
/// for EOF: Chrome keeps the connection alive, so reading to end would time out
/// on an otherwise healthy endpoint.
async fn http_get(port: u16, path: &str) -> Result<String> {
    let mut stream = timeout(
        Duration::from_secs(2),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .context("MAX browser DevTools endpoint did not appear")??;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(index) = find(&buffer, b"\r\n\r\n") {
            break index + 4;
        }
        if Instant::now() > deadline {
            bail!("DevTools response headers timed out");
        }
        let read = timeout(
            deadline.saturating_duration_since(Instant::now()),
            stream.read(&mut chunk),
        )
        .await
        .context("DevTools response headers timed out")??;
        if read == 0 {
            bail!("DevTools closed the connection before sending headers");
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > 1 << 20 {
            bail!("DevTools response headers are too large");
        }
    };

    let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        bail!("DevTools endpoint returned an error");
    }
    let content_length = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse::<usize>().ok())
            .flatten()
    });
    let chunked = head.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
        })
    });

    let mut body = buffer[header_end..].to_vec();
    if let Some(length) = content_length {
        if length > 1 << 20 {
            bail!("DevTools response is too large");
        }
        while body.len() < length {
            if Instant::now() > deadline {
                bail!("DevTools response body timed out");
            }
            let read = timeout(
                deadline.saturating_duration_since(Instant::now()),
                stream.read(&mut chunk),
            )
            .await
            .context("DevTools response body timed out")??;
            if read == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..read]);
        }
        body.truncate(length);
        return Ok(String::from_utf8_lossy(&body).to_string());
    }
    if chunked {
        let mut out = Vec::new();
        loop {
            if Instant::now() > deadline {
                bail!("DevTools chunked response timed out");
            }
            let Some(index) = find(&body, b"\r\n") else {
                let read = timeout(
                    deadline.saturating_duration_since(Instant::now()),
                    stream.read(&mut chunk),
                )
                .await
                .context("DevTools chunked response timed out")??;
                if read == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..read]);
                continue;
            };
            let line = String::from_utf8_lossy(&body[..index]).to_string();
            let size = usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16)
                .unwrap_or(0);
            let start = index + 2;
            if size == 0 {
                break;
            }
            while body.len() < start + size + 2 {
                let read = timeout(
                    deadline.saturating_duration_since(Instant::now()),
                    stream.read(&mut chunk),
                )
                .await
                .context("DevTools chunked response timed out")??;
                if read == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..read]);
            }
            if body.len() < start + size {
                break;
            }
            out.extend_from_slice(&body[start..start + size]);
            body.drain(..(start + size + 2).min(body.len()));
            if out.len() > 1 << 20 {
                bail!("DevTools response is too large");
            }
        }
        return Ok(String::from_utf8_lossy(&out).to_string());
    }
    // No framing information: fall back to reading until the peer closes.
    loop {
        if Instant::now() > deadline {
            break;
        }
        let read = timeout(
            deadline.saturating_duration_since(Instant::now()),
            stream.read(&mut chunk),
        )
        .await
        .context("DevTools response timed out")??;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
        if body.len() > 1 << 20 {
            bail!("DevTools response is too large");
        }
    }
    Ok(String::from_utf8_lossy(&body).to_string())
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_urls_require_a_leading_minus() {
        assert_eq!(
            group_id_from_url("https://web.max.ru/-80425095163241").as_deref(),
            Some("-80425095163241")
        );
        assert_eq!(
            group_id_from_url("https://web.max.ru/-80425095163241/").as_deref(),
            Some("-80425095163241")
        );
        assert!(group_id_from_url("https://web.max.ru/80425095163241").is_none());
        assert!(group_id_from_url("https://web.max.ru/-").is_none());
        assert!(group_id_from_url("https://web.max.ru/-12/chat").is_none());
        assert!(group_id_from_url("https://web.max.ru/-12x").is_none());
        assert!(group_id_from_url("https://evil.example/-12").is_none());
    }
}
