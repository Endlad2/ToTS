//! Headless MAX browser used by the MAX provider.
//!
//! MAX accepts one application socket per device, so a second WebSocket from
//! our own process is closed immediately. The provider therefore reuses the
//! socket of a real MAX page: a hidden Chrome (desktop) or the app's hidden
//! WebView (phones) loads `web.max.ru`, and a small shim injected before the
//! app boots lets us send opcodes through that page's own connection and run
//! the Calls API from its origin and cookies.
//!
//! Nothing is scraped from traffic captures and no protocol library is used:
//! the same page that the user logged in with answers the requests.

use crate::{Error, Result};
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
use tokio_tungstenite::{connect_async, tungstenite::client::IntoClientRequest, tungstenite::Message};

const START_TIMEOUT: Duration = Duration::from_secs(60);
const STEP_TIMEOUT: Duration = Duration::from_secs(45);

/// Shim installed with `Page.addScriptToEvaluateOnNewDocument`, i.e. before the
/// MAX application creates its WebSocket.
///
/// It keeps a reference to the application socket, adds its own message
/// listener (the app keeps receiving everything) and exposes
/// `window.__totsMax.request(opcode, payload)` for the ToTS process.
pub const SHIM: &str = r#"(() => {
  if (window.__totsMax) return;
  const Native = window.WebSocket;
  const state = { socket: null, seq: 40000, pending: new Map() };

  // ── MessagePack (only what the MAX application frames need) ──────────────
  function decode(buf, start) {
    let pos = start;
    const take = n => { const s = buf.subarray(pos, pos + n); pos += n; return s; };
    const u8 = () => buf[pos++];
    const read = () => {
      const b = u8();
      if (b <= 0x7f) return b;
      if (b >= 0xe0 && b <= 0xff) return b - 0x100;
      if (b >= 0xa0 && b <= 0xbf) { const n = b & 0x1f; return utf8(take(n)); }
      if (b >= 0x90 && b <= 0x9f) { const n = b & 0x0f; const a = []; for (let i = 0; i < n; i++) a.push(read()); return a; }
      if (b >= 0x80 && b <= 0x8f) { const n = b & 0x0f; const m = {}; for (let i = 0; i < n; i++) { const k = read(); m[String(k)] = read(); } return m; }
      switch (b) {
        case 0xc0: return null;
        case 0xc2: return false;
        case 0xc3: return true;
        case 0xcc: return u8();
        case 0xcd: { const v = (buf[pos] << 8) | buf[pos + 1]; pos += 2; return v; }
        case 0xce: { const v = (buf[pos] << 24 | buf[pos + 1] << 16 | buf[pos + 2] << 8 | buf[pos + 3]) >>> 0; pos += 4; return v; }
        case 0xcf: case 0xd3: { let v = 0; for (let i = 0; i < 8; i++) v = v * 256 + buf[pos + i]; pos += 8; return v; }
        case 0xd0: { const v = u8(); return v > 127 ? v - 256 : v; }
        case 0xd1: { const v = (buf[pos] << 8) | buf[pos + 1]; pos += 2; return v > 32767 ? v - 65536 : v; }
        case 0xd2: { const v = (buf[pos] << 24 | buf[pos + 1] << 16 | buf[pos + 2] << 8 | buf[pos + 3]); pos += 4; return v; }
        case 0xca: { const v = new DataView(buf.buffer, buf.byteOffset + pos, 4).getFloat32(0); pos += 4; return v; }
        case 0xcb: { const v = new DataView(buf.buffer, buf.byteOffset + pos, 8).getFloat64(0); pos += 8; return v; }
        case 0xd9: { const n = u8(); return utf8(take(n)); }
        case 0xda: { const n = (buf[pos] << 8) | buf[pos + 1]; pos += 2; return utf8(take(n)); }
        case 0xdb: { const n = (buf[pos] << 24 | buf[pos + 1] << 16 | buf[pos + 2] << 8 | buf[pos + 3]) >>> 0; pos += 4; return utf8(take(n)); }
        case 0xc4: { const n = u8(); return take(n).slice(); }
        case 0xc5: { const n = (buf[pos] << 8) | buf[pos + 1]; pos += 2; return take(n).slice(); }
        case 0xc6: { const n = (buf[pos] << 24 | buf[pos + 1] << 16 | buf[pos + 2] << 8 | buf[pos + 3]) >>> 0; pos += 4; return take(n).slice(); }
        case 0xdc: { const n = (buf[pos] << 8) | buf[pos + 1]; pos += 2; const a = []; for (let i = 0; i < n; i++) a.push(read()); return a; }
        case 0xdd: { const n = (buf[pos] << 24 | buf[pos + 1] << 16 | buf[pos + 2] << 8 | buf[pos + 3]) >>> 0; pos += 4; const a = []; for (let i = 0; i < n; i++) a.push(read()); return a; }
        case 0xde: { const n = (buf[pos] << 8) | buf[pos + 1]; pos += 2; const m = {}; for (let i = 0; i < n; i++) { const k = read(); m[String(k)] = read(); } return m; }
        case 0xdf: { const n = (buf[pos] << 24 | buf[pos + 1] << 16 | buf[pos + 2] << 8 | buf[pos + 3]) >>> 0; pos += 4; const m = {}; for (let i = 0; i < n; i++) { const k = read(); m[String(k)] = read(); } return m; }
        case 0xd4: case 0xd5: case 0xd6: case 0xd7: case 0xd8: {
          const size = 1 << (b - 0xd4); u8(); return utf8(take(size));
        }
        case 0xc7: { const n = u8(); u8(); return utf8(take(n)); }
        case 0xc8: { const n = (buf[pos] << 8) | buf[pos + 1]; pos += 2; u8(); return utf8(take(n)); }
        case 0xc9: { const n = (buf[pos] << 24 | buf[pos + 1] << 16 | buf[pos + 2] << 8 | buf[pos + 3]) >>> 0; pos += 4; u8(); return utf8(take(n)); }
        default: throw new Error('msgpack ' + b);
      }
    };
    return read();
  }
  const utf8 = bytes => new TextDecoder('utf-8').decode(bytes);

  // LZ4 block decompression (the header flag is a size hint, the body is a block).
  function lz4(src) {
    const out = [];
    let i = 0;
    while (i < src.length) {
      const token = src[i++];
      let literals = token >> 4;
      if (literals === 15) { let b; do { b = src[i++]; literals += b; } while (b === 255); }
      for (let k = 0; k < literals; k++) out.push(src[i++]);
      if (i >= src.length) break;
      const offset = src[i++] | (src[i++] << 8);
      let matchLength = (token & 15) + 4;
      if ((token & 15) === 15) { let b; do { b = src[i++]; matchLength += b; } while (b === 255); }
      const start = out.length - offset;
      if (start < 0) throw new Error('lz4 offset');
      for (let k = 0; k < matchLength; k++) out.push(out[start + k]);
    }
    return Uint8Array.from(out);
  }

  // Encode just an empty map / small flat objects.
  function encode(value) {
    if (value === null || value === undefined) return [0xc0];
    if (typeof value === 'boolean') return [value ? 0xc3 : 0xc2];
    if (typeof value === 'number') {
      if (Number.isInteger(value) && value >= 0 && value < 128) return [value];
      if (Number.isInteger(value) && value < 0 && value >= -32) return [value & 0xff];
      if (Number.isInteger(value) && value >= 0 && value <= 0xffff) return [0xcd, value >> 8, value & 0xff];
      const out = [0xd3];
      const big = BigInt(Math.round(value));
      for (let shift = 56n; shift >= 0n; shift -= 8n) out.push(Number((big >> shift) & 0xffn));
      return out;
    }
    if (typeof value === 'string') {
      const bytes = new TextEncoder().encode(value);
      if (bytes.length < 32) return [0xa0 | bytes.length, ...bytes];
      return [0xd9, bytes.length, ...bytes];
    }
    if (Array.isArray(value)) return [0x90 | value.length, ...value.flatMap(encode)];
    const keys = Object.keys(value);
    const out = [0x80 | keys.length];
    for (const key of keys) { out.push(...encode(key), ...encode(value[key])); }
    return out;
  }

  function onFrame(event) {
    let data = event.data;
    if (!(data instanceof ArrayBuffer)) return;
    const frame = new Uint8Array(data);
    if (frame.length < 10 || frame[0] !== 10) return;
    const seq = (frame[2] << 8) | frame[3];
    const waiter = state.pending.get(seq);
    if (!waiter) return;
    state.pending.delete(seq);
    const cmd = frame[1];
    const opcode = (frame[4] << 8) | frame[5];
    const flag = frame[6];
    let length = (frame[7] << 16) | (frame[8] << 8) | frame[9];
    let body = frame.subarray(10, 10 + length);
    try {
      if (flag === 0xff || flag === 0x0a) body = lz4(body);
      else if (flag !== 0) body = lz4(body);
      const payload = body.length ? decode(new Uint8Array(body), 0) : {};
      if (cmd === 1) waiter.resolve({ opcode, payload });
      else if (cmd === 3) waiter.reject('refused: ' + JSON.stringify(payload && payload.error || opcode));
      else waiter.resolve({ opcode, payload: {} });
    } catch (e) { waiter.reject('decode: ' + e.message); }
  }

  function Wrapped(url, protocols) {
    const ws = protocols === undefined ? new Native(url) : new Native(url, protocols);
    if (String(url).indexOf('oneme.ru') >= 0) {
      state.socket = ws;
      ws.addEventListener('message', onFrame);
      ws.addEventListener('close', () => {
        if (state.socket === ws) state.socket = null;
        for (const waiter of state.pending.values()) waiter.reject('socket closed');
        state.pending.clear();
      });
    }
    return ws;
  }
  Wrapped.prototype = Native.prototype;
  Wrapped.CONNECTING = 0; Wrapped.OPEN = 1; Wrapped.CLOSING = 2; Wrapped.CLOSED = 3;
  window.WebSocket = Wrapped;

  window.__totsMax = {
    state,
    ready: () => !!state.socket && state.socket.readyState === 1,
    request: (opcode, payload) => new Promise((resolve, reject) => {
      const ws = state.socket;
      if (!ws || ws.readyState !== 1) { reject('socket is not open'); return; }
      const seq = state.seq++;
      const body = encode(payload || {});
      const frame = [10, 0, (seq >> 8) & 0xff, seq & 0xff, (opcode >> 8) & 0xff, opcode & 0xff,
        (body.length >> 24) & 0xff, (body.length >> 16) & 0xff, (body.length >> 8) & 0xff, body.length & 0xff,
        ...body];
      state.pending.set(seq, { resolve, reject });
      setTimeout(() => { if (state.pending.delete(seq)) reject('opcode ' + opcode + ' timed out'); }, 20000);
      ws.send(Uint8Array.from(frame));
    }),
  };
})();"#;

/// Runs in the page after the shim is ready: call token → Calls session →
/// conversation for the bound group → ICE/TURN assignment.
///
/// `GROUP` is substituted with the JSON-encoded group id.
pub fn turn_script(group_id: &str) -> String {
    format!(
        r#"(async () => {{
  const group = {group};
  const apiKey = 'CNHIJPLGDIHBABABA';
  const fail = stage => ({{ ok: false, stage }});
  if (!window.__totsMax) return fail('shim');
  for (let i = 0; i < 40 && !window.__totsMax.ready(); i++) {{
    await new Promise(done => setTimeout(done, 500));
  }}
  if (!window.__totsMax.ready()) return fail('socket');
  let callToken;
  try {{
    const answer = await window.__totsMax.request(158, {{}});
    callToken = answer && answer.payload && answer.payload.token;
  }} catch (e) {{ return {{ ok: false, stage: 'call-token: ' + String(e).slice(0, 120) }}; }}
  if (!callToken) return fail('call-token: empty');
  const form = fields => new URLSearchParams(Object.assign({{
    format: 'JSON', application_key: apiKey,
  }}, fields)).toString();
  const post = async fields => {{
    const response = await fetch('https://calls.okcdn.ru/fb.do', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/x-www-form-urlencoded' }},
      body: form(fields),
    }});
    return response.json();
  }};
  let login;
  try {{
    login = await post({{
      method: 'auth.anonymLogin',
      session_data: JSON.stringify({{
        auth_token: callToken, client_type: 'SDK_JS', client_version: '1.1',
        device_id: crypto.randomUUID(), version: 3,
      }}),
    }});
  }} catch (e) {{ return fail('calls-login'); }}
  const sessionKey = login && login.session_key;
  if (!sessionKey) return fail('calls-login');
  const conversationId = crypto.randomUUID();
  let started;
  try {{
    started = await post({{
      method: 'vchat.startConversation',
      conversationId, isVideo: 'false', protocolVersion: '5', session_key: sessionKey,
      payload: JSON.stringify({{ is_video: false, chat_id: group }}),
    }});
  }} catch (e) {{ return fail('call'); }}
  let id = conversationId;
  if (started && typeof started.id === 'string' && started.id.length === 36) id = started.id;
  else if (started && typeof started.conversationId === 'string' && started.conversationId.length === 36) id = started.conversationId;
  try {{
    await post({{
      method: 'vchat.joinConversation', conversationId: id, isVideo: 'false',
      session_key: sessionKey, payload: JSON.stringify({{ is_video: false }}),
    }});
  }} catch (e) {{ /* the owner is already in the call */ }}
  let ice;
  try {{
    ice = await post({{ method: 'vchat.getConversationParams', conversationId: id, session_key: sessionKey }});
  }} catch (e) {{ return fail('params'); }}
  const turn = ice && (ice.turn_server || (ice.turn_servers || [])[0] || null);
  const stun = ice && (ice.stun_server || (ice.stun_servers || [])[0] || null);
  if (!turn) return fail('turn');
  const urls = Array.isArray(turn.urls) ? turn.urls : (typeof turn.urls === 'string' ? turn.urls.split(',') : []);
  return {{
    ok: true,
    conversation_id: id,
    username: turn.username || turn.user || '',
    password: turn.credential || turn.password || '',
    urls: urls.map(url => String(url).trim()).filter(url => url.indexOf('turn:') === 0),
    stun: stun ? (Array.isArray(stun.urls) ? stun.urls : [stun.urls]).filter(url => String(url).indexOf('stun:') === 0) : [],
  }};
}})()"#,
        group = serde_json::to_string(group_id).unwrap_or_else(|_| "\"\"".into())
    )
}

/// One TURN assignment obtained from the bound MAX call.
#[derive(Debug, Clone)]
pub struct Assignment {
    pub username: String,
    pub password: String,
    pub urls: Vec<String>,
    pub stun: Vec<String>,
    pub conversation_id: Option<String>,
}

impl Assignment {
    pub fn parse(value: &Value) -> Result<Self> {
        if value.get("ok").and_then(Value::as_bool) != Some(true) {
            let stage = value
                .get("stage")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            return Err(Error::Provider(format!(
                "MAX call assignment failed at {stage}"
            )));
        }
        let text = |key: &str| value.get(key).and_then(Value::as_str).unwrap_or("");
        let list = |key: &str| {
            value
                .get(key)
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        };
        let urls = list("urls")
            .into_iter()
            .filter(|url| url.starts_with("turn:") && !url.to_ascii_lowercase().contains("transport=tcp"))
            .collect::<Vec<_>>();
        if urls.is_empty() || text("username").is_empty() || text("password").is_empty() {
            return Err(Error::Provider(
                "MAX call did not provide usable UDP TURN credentials".into(),
            ));
        }
        Ok(Self {
            username: text("username").to_owned(),
            password: text("password").to_owned(),
            urls,
            stun: list("stun"),
            conversation_id: value
                .get("conversation_id")
                .and_then(Value::as_str)
                .map(str::to_owned),
        })
    }
}

/// Hidden browser holding the logged-in MAX page.
pub struct Browser {
    port: u16,
    child: Option<Child>,
}

impl Browser {
    /// Attach to the profile's browser, or start a headless one.
    pub async fn open(profile: &Path, group_url: &str) -> Result<Self> {
        std::fs::create_dir_all(profile)
            .map_err(|_| Error::Provider("cannot create the MAX browser profile".into()))?;
        // Only one Chrome may own a profile, so a restart attaches instead of
        // fighting the profile lock.
        if let Some(port) = published_port(profile).await {
            if let Ok(targets) = list_targets(port).await {
                if targets
                    .iter()
                    .any(|target| target.url.starts_with("https://web.max.ru"))
                    || !targets.is_empty()
                {
                    return Ok(Self { port, child: None });
                }
            }
        }
        let executable = locate_browser()?;
        let mut child = Command::new(&executable)
            .arg("--headless=new")
            .arg("--remote-debugging-port=0")
            .arg(format!("--user-data-dir={}", profile.display()))
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--disable-blink-features=AutomationControlled")
            .arg("--disable-features=Translate")
            .arg("--mute-audio")
            .arg(group_url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Error::Provider("cannot start the MAX browser".into()))?;
        let deadline = Instant::now() + START_TIMEOUT;
        loop {
            if let Some(port) = published_port(profile).await {
                if list_targets(port).await.is_ok() {
                    return Ok(Self {
                        port,
                        child: Some(child),
                    });
                }
            }
            if Instant::now() > deadline {
                let _ = child.start_kill();
                return Err(Error::Provider(
                    "MAX browser did not expose its debugging port".into(),
                ));
            }
            if child
                .try_wait()
                .ok()
                .flatten()
                .is_some()
                && published_port(profile).await.is_none()
            {
                // Chrome forwarded to an already running instance; keep polling
                // its published port instead of failing.
            }
            sleep(Duration::from_millis(500)).await;
        }
    }

    pub async fn close(mut self) {
        let _ = close_browser(self.port).await;
        if let Some(mut child) = self.child.take() {
            let _ = timeout(Duration::from_secs(5), child.wait()).await;
            let _ = child.start_kill();
        }
    }

    /// Obtain a TURN assignment for the bound group through the page.
    ///
    /// Everything happens on one DevTools session: script registrations belong
    /// to that session, so disconnecting between "install the bridge" and "ask
    /// the page" would silently drop the bridge.
    pub async fn assignment(&self, group_id: &str) -> Result<Assignment> {
        let target = self.wait_for_page().await?;
        let mut socket = connect(&target.websocket).await?;
        call(&mut socket, 1, "Page.enable", Value::Null).await?;
        call(&mut socket, 2, "Runtime.enable", Value::Null).await?;
        call(
            &mut socket,
            3,
            "Page.addScriptToEvaluateOnNewDocument",
            json!({"source": SHIM}),
        )
        .await?;
        call(&mut socket, 4, "Page.reload", json!({"ignoreCache": false})).await?;
        wait_for_shim(&mut socket).await?;
        let value = evaluate(&mut socket, &turn_script(group_id)).await?;
        Assignment::parse(&value)
    }

    async fn wait_for_page(&self) -> Result<PageTarget> {
        let deadline = Instant::now() + START_TIMEOUT;
        loop {
            if let Ok(targets) = list_targets(self.port).await {
                if let Some(target) = targets
                    .into_iter()
                    .find(|target| target.url.starts_with("https://web.max.ru"))
                {
                    return Ok(target);
                }
            }
            if Instant::now() > deadline {
                return Err(Error::Provider("MAX page did not load".into()));
            }
            sleep(Duration::from_millis(500)).await;
        }
    }
}

struct PageTarget {
    websocket: String,
    url: String,
}

fn locate_browser() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("TOTS_MAX_BROWSER") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
    }
    let candidates: Vec<PathBuf> = if cfg!(windows) {
        ["PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"]
            .into_iter()
            .filter_map(std::env::var_os)
            .flat_map(|base| {
                let base = PathBuf::from(base);
                [
                    base.join("Google/Chrome/Application/chrome.exe"),
                    base.join("Chromium/Application/chrome.exe"),
                    base.join("Microsoft/Edge/Application/msedge.exe"),
                ]
            })
            .collect()
    } else if cfg!(target_os = "macos") {
        [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect()
    } else {
        [
            "google-chrome",
            "google-chrome-stable",
            "chromium",
            "chromium-browser",
            "microsoft-edge",
        ]
        .into_iter()
        .flat_map(|name| {
            ["/usr/bin", "/usr/local/bin", "/snap/bin", "/opt/google/chrome"]
                .into_iter()
                .map(move |dir| PathBuf::from(dir).join(name))
        })
        .collect()
    };
    candidates
        .into_iter()
        .find(|path| path.is_file())
        .ok_or_else(|| {
            Error::Provider(
                "Cannot find Chrome/Chromium/Edge for the MAX call; install one or set TOTS_MAX_BROWSER"
                    .into(),
            )
        })
}

async fn published_port(profile: &Path) -> Option<u16> {
    let raw = tokio::fs::read_to_string(profile.join("DevToolsActivePort"))
        .await
        .ok()?;
    raw.lines().next()?.trim().parse().ok()
}

async fn list_targets(port: u16) -> Result<Vec<PageTarget>> {
    let body = http_get(port, "/json/list").await?;
    let targets: Value = serde_json::from_str(&body)
        .map_err(|_| Error::Provider("cannot read the MAX browser targets".into()))?;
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

/// Poll until the injected bridge is live in the reloaded document.
async fn wait_for_shim(
    socket: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        if let Ok(Value::Bool(true)) = evaluate(socket, "!!(window.__totsMax)").await {
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err(Error::Provider(
                "MAX page did not accept the ToTS bridge".into(),
            ));
        }
        sleep(Duration::from_millis(500)).await;
    }
}

/// Send one DevTools command and wait for its acknowledgement.
async fn call(
    socket: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    id: u64,
    method: &str,
    params: Value,
) -> Result<()> {
    let command = if params.is_null() {
        json!({"id": id, "method": method})
    } else {
        json!({"id": id, "method": method, "params": params})
    };
    socket
        .send(Message::Text(command.to_string().into()))
        .await
        .map_err(|_| Error::Provider("cannot control the MAX browser".into()))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::Provider(format!(
                "MAX browser did not answer {method}"
            )));
        }
        let message = match timeout(remaining, socket.next()).await {
            Ok(Some(Ok(message))) => message,
            Ok(Some(Err(_))) | Ok(None) => {
                return Err(Error::Provider("MAX browser closed the connection".into()))
            }
            Err(_) => {
                return Err(Error::Provider(format!(
                    "MAX browser did not answer {method}"
                )))
            }
        };
        let text = match message {
            Message::Text(text) => text.to_string(),
            Message::Binary(bytes) => String::from_utf8_lossy(&bytes).to_string(),
            _ => continue,
        };
        let Ok(reply) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        if reply.get("id").and_then(Value::as_u64) != Some(id) {
            continue;
        }
        if reply.get("error").is_some() {
            return Err(Error::Provider(format!("MAX browser refused {method}")));
        }
        return Ok(());
    }
}

async fn evaluate(
    socket: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    expression: &str,
) -> Result<Value> {
    let command = json!({
        "id": 7,
        "method": "Runtime.evaluate",
        "params": {"expression": expression, "returnByValue": true, "awaitPromise": true},
    });
    socket
        .send(Message::Text(command.to_string().into()))
        .await
        .map_err(|_| Error::Provider("cannot run the MAX page script".into()))?;
    let deadline = Instant::now() + STEP_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::Provider("MAX page script timed out".into()));
        }
        let message = match timeout(remaining, socket.next()).await {
            Ok(Some(Ok(message))) => message,
            Ok(Some(Err(_))) | Ok(None) => {
                return Err(Error::Provider("MAX page connection closed".into()))
            }
            Err(_) => return Err(Error::Provider("MAX page script timed out".into())),
        };
        let text = match message {
            Message::Text(text) => text.to_string(),
            Message::Binary(bytes) => String::from_utf8_lossy(&bytes).to_string(),
            _ => continue,
        };
        let Ok(reply) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        if reply.get("id").and_then(Value::as_u64) != Some(7) {
            continue;
        }
        if let Some(error) = reply.pointer("/result/exceptionDetails") {
            let text = error
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("page error");
            return Err(Error::Provider(format!("MAX page script failed: {text}")));
        }
        return Ok(reply
            .pointer("/result/result/value")
            .cloned()
            .unwrap_or(Value::Null));
    }
}

async fn connect(
    websocket: &str,
) -> Result<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>> {
    let request = websocket
        .into_client_request()
        .map_err(|_| Error::Provider("invalid MAX browser socket".into()))?;
    let (socket, _) = timeout(Duration::from_secs(5), connect_async(request))
        .await
        .map_err(|_| Error::Provider("cannot connect to the MAX browser".into()))?
        .map_err(|_| Error::Provider("cannot connect to the MAX browser".into()))?;
    Ok(socket)
}

async fn close_browser(port: u16) -> Result<()> {
    let version = http_get(port, "/json/version").await?;
    let version: Value = serde_json::from_str(&version)
        .map_err(|_| Error::Provider("cannot read the MAX browser version".into()))?;
    let Some(websocket) = version.get("webSocketDebuggerUrl").and_then(Value::as_str) else {
        return Ok(());
    };
    let mut socket = connect(websocket).await?;
    let _ = socket
        .send(Message::Text(json!({"id": 1, "method": "Browser.close"}).to_string().into()))
        .await;
    Ok(())
}

/// Framed HTTP/1.1 GET for the loopback DevTools endpoint (Chrome keeps the
/// connection alive, so reading to EOF would hang).
async fn http_get(port: u16, path: &str) -> Result<String> {
    let mut stream = timeout(Duration::from_secs(2), TcpStream::connect(("127.0.0.1", port)))
        .await
        .map_err(|_| Error::Provider("MAX browser is not listening".into()))?
        .map_err(|_| Error::Provider("MAX browser is not listening".into()))?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|_| Error::Provider("cannot query the MAX browser".into()))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(index) = find(&buffer, b"\r\n\r\n") {
            break index + 4;
        }
        if Instant::now() > deadline {
            return Err(Error::Provider("MAX browser did not answer".into()));
        }
        let read = timeout(
            deadline.saturating_duration_since(Instant::now()),
            stream.read(&mut chunk),
        )
        .await
        .map_err(|_| Error::Provider("MAX browser did not answer".into()))?
        .map_err(|_| Error::Provider("MAX browser did not answer".into()))?;
        if read == 0 {
            return Err(Error::Provider("MAX browser closed the connection".into()));
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > 1 << 20 {
            return Err(Error::Provider("MAX browser answer is too large".into()));
        }
    };
    let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return Err(Error::Provider("MAX browser rejected the request".into()));
    }
    let length = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse::<usize>().ok())
            .flatten()
    });
    let mut body = buffer[header_end..].to_vec();
    if let Some(length) = length {
        if length > 1 << 20 {
            return Err(Error::Provider("MAX browser answer is too large".into()));
        }
        while body.len() < length {
            let read = timeout(
                deadline.saturating_duration_since(Instant::now()),
                stream.read(&mut chunk),
            )
            .await
            .map_err(|_| Error::Provider("MAX browser did not answer".into()))?
            .map_err(|_| Error::Provider("MAX browser did not answer".into()))?;
            if read == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..read]);
        }
        body.truncate(length);
    }
    Ok(String::from_utf8_lossy(&body).to_string())
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The browser opened by the latest `assignment`, so the provider pool can keep
/// it alive between TURN refreshes.
static CURRENT: std::sync::Mutex<Option<BrowserHandle>> = std::sync::Mutex::new(None);

/// Opaque handle owning the hidden browser.
pub struct BrowserHandle(Browser);

/// Take ownership of the browser opened by the last `assignment`.
pub fn take_current() -> Option<Browser> {
    CURRENT
        .lock()
        .ok()
        .and_then(|mut current| current.take())
        .map(|handle| handle.0)
}

pub fn store_current(browser: Browser) {
    let previous = CURRENT
        .lock()
        .map(|mut current| current.replace(BrowserHandle(browser)));
    // Dropping the handle closes the old browser outside the lock.
    drop(previous);
}

/// Stop the hidden browser that belongs to a MAX profile.
pub async fn shutdown(profile: &Path) {
    if let Some(port) = published_port(profile).await {
        let _ = close_browser(port).await;
    }
}
