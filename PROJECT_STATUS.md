## Provider-sourced TURN and VK WorkSpace (2026-12-07)

The `mine-turns-dtls` branch's TURN work is kept intact: TURN over DTLS
(`turn_dtls.rs`), reusable send/receive buffers, allocation maintenance driven
by both `recv` and `keepalive`, and one allocation per worker. What changed is
the credential source. TURN credentials now normally come from the providers,
not from an operator-hosted relay:

- `tots-core/src/providers/turn_workers.rs` owns the single worker layout:
  every TURN worker has its own allocation/socket/session and one credential
  backs a bounded cohort. The cohort size travels with the bootstrap
  (`ProviderBootstrap::workers_per_credential`) because it is a relay quota: a
  live VK WorkSpace assignment accepts 20 allocations (the 21st answers `486`),
  the documented coturn deployment 27. `vk-workspace` accepts a
  `workers_per_credential` override (1–64).
  `TurnUdpPath::connect_issued` picks the scheme from the credential
  (`turn:` = TURN/UDP, `turns:` = TURN/DTLS with an optional private CA carried
  on `TurnCredentials::ca_pem`).
- `mine-turns` stays available as an optional provider for an operator relay;
  it now delegates the same mapping and connection path.
- New `vk-workspace` provider (`Providers/workspace.rs`, aliases `workspace`,
  `vk-teams`, `myteam`): a VK WorkSpace (VK Teams) guest call link
  (`https://calls.myteam.mail.ru/join/<code>`) is enough. The provider opens a
  guest session, exchanges it for a call-service token, joins the conversation
  anonymously and returns the TURN assignment. No account, cookie or token is
  configured. `WorkspacePool` joins once per link per few minutes (single
  flight) so a 50-worker client performs two joins, and drops the cache when a
  worker could not use the assignment.
- `Providers/captcha_solver` is a separate Apache-2.0 crate that solves VK
  SmartCaptcha when a provider flow answers `error_code: 14`: challenge page
  parsing, hashcash PoW, widget announcement, and a checkbox or slider answer
  whose swap prefixes are ranked by seam continuity. Requests use `primp` for a
  desktop-Chrome TLS/HTTP2 fingerprint, with `primp-rustls =0.23.40` and
  `primp-tokio-rustls =0.26.5` pinned because `primp 1.3.1` compiles against
  those exact fork releases. Errors never carry a response body, redirect URL or
  session token.
- Wiring: `ProviderName::Workspace` with config validation and capacity, server
  `db`/`api` persistence and validation, desktop and Android worker pools with
  `workers_vk_workspace` telemetry, and capacity checks that apply to a primary
  or fallback `vk-workspace` provider. Both clients use `connect_issued`, so a
  provider that ever advertises `turns:` gets DTLS without new worker code.
- `cargo check --workspace --all-targets`, `cargo test` for core/client/server/
  Android and `cargo test` for `Providers/captcha_solver` pass locally
  (TURN DTLS/coturn tests remain opt-in and ignored). Android/OpenWrt cross
  builds were not run (no NDK/toolchain in this environment); the new
  `primp`/`aws-lc-rs` dependency tree is the item to watch there.

### Live check against a real guest invitation

`tots-core/examples/workspace_live.rs` runs the provider against a real
invitation and opens real allocations. Against
a real VK WorkSpace guest invitation it confirmed:

- the whole guest flow works end to end (`rapi/auth/guest` → `wim/aim/startSession`
  → `rapi/okcalls/getAuthToken` → `auth.anonymLogin` →
  `vchat.joinConversationByLink`) in 1–2.5 s and returns one TURN assignment:
  `turn:90.156.236.120:19302`, `turn:95.163.34.189:19302`;
- both relay endpoints complete Allocate/CreatePermission/ChannelBind in
  ~0.4 s and accept a real encrypted ToTS datagram (the RTP-wrapped channel
  data path), then deallocate;
- the relay quota per assignment is **20**, not 27: allocations 1..=20 succeed
  and the 21st answers `486 Allocation Quota Reached`. The quota is released on
  deallocation and the same 20 succeed again in the next round. `turn_workers`
  therefore takes the cohort size from the bootstrap instead of a global
  constant, and `vk-workspace` defaults to 20 with a
  `workers_per_credential` override (1–64);
- `WorkspacePool` caching works: the second acquire is a cache hit (~80 µs vs
  ~1–2 s), so a multi-worker client performs one join per link;
- the real `tots-client` binary accepts the provider, joins, allocates and then
  reports probe timeouts only because the checked peer (`1.1.1.1:7801`) is not a
  ToTS server. A full tunnel could not be measured here: the test host is behind
  NAT (public `155.254.35.209`, local `192.168.1.102`), so the relay cannot
  deliver return traffic to a locally started `tots-server`.

Two defects were found and fixed by this check: the AIM session id is spelled
`aimsid` in the wire reply (the provider read `aimSid` and always failed), and
TURN errors now name the failed operation (`Allocate`/`CreatePermission`/…)
instead of only a numeric code.

### End-to-end tunnel through a provider relay

A real config was issued by the management API of the live server
(`31.77.148.203`, new `tots-server` binary) with `provider: "vk-workspace"`, and
a client was run inside a Docker container with `CAP_NET_ADMIN` and
`/dev/net/tun` so a real TUN could be installed:

- 4/4 workers healthy, one TURN allocation each, RTT 134–142 ms;
- `curl https://api.ipify.org` through the tunnel returned the **server's**
  public address (`31.77.148.203`) on every attempt, i.e. traffic really
  traversed `client → VK relay → ToTS server → Internet`;
- a 5 MB and a 20 MB download completed through the tunnel with
  `tun_rx_mb` matching the transferred size, no retransmits and 5/5 subsequent
  requests successful. Measured throughput was ~0.43 MB/s with one worker and
  ~0.5 MB/s with four (≈4 Mbit/s), which is the public relay's capacity for this
  path, not a client limit;
- the client must run with `--egress-interface` (or an equivalent protected
  socket) as soon as the full-tunnel routes are installed: without it the
  provider's own HTTPS bootstrap is pulled into the TUN and the join fails. This
  is the documented egress-pinning invariant, now confirmed on a real
  provider-issued TURN path.

One environment issue was diagnosed during the run and is **not** a ToTS defect:
the test server also runs another VPN service whose TUN (`mrttraw0`) uses the
same `10.77.0.0/16` subnet, so the kernel routed the client's virtual IP to that
interface instead of `tots0` and return traffic never reached the ToTS client.
A `/32` route to `tots0` made the tunnel work. Two ToTS instances on one host
must not share a virtual subnet.

## Android API 24 linker fix (2026-11-14)

Android arm64 builds now target API 24 by default and CI/Release pin `ANDROID_API=24`. The WebRTC interface-enumeration dependency references bionic `getifaddrs`/`freeifaddrs`, which are unavailable when linking against Android API 23. `scripts/build-android.sh` rejects API levels below 24 with a direct diagnostic so the undefined-symbol linker failure cannot silently return.

## Android client crate (2026-11-14)

Added a separate `tots-android` workspace crate based on the current desktop client worker/provider dataplane. It preserves multi-provider workers, `--workers_percent`, failover/recovery, flowlet scheduling, telemetry, relay/probe modes and config handling. Android TUN is supplied through `VpnService` with `SCM_RIGHTS` over an abstract local socket (`--tun-fd-socket`); legacy inherited `--tun-fd` remains for launchers that guarantee descriptor inheritance. The crate does not create a Linux/Windows TUN or manage Android routes/DNS.

`tots-android` is built as a normal PIE executable. `tots-android/build.rs` supports standalone builder mode used by `scripts/build-android.sh`: it cross-builds the executable and then moves the final artifact to `dist/android/<abi>/libtots.so`. Cargo-mode execution of the same build script only stamps the Android soname, avoiding recursive Cargo builds. CI/release now build `arm64-v8a`, `armeabi-v7a`, and `x86_64`; the release packages all three under `jniLibs/<abi>/libtots.so`.

This packaging environment still has no Rust toolchain or Android NDK, so the new Android target could not be compiled locally. Static manifest/script/source checks are performed here; GitHub Android CI is the compile/link gate. Future APK integration must ensure ToTS's own transport sockets bypass the `VpnService` full-tunnel path, e.g. by excluding the hosting package/UID or an equivalent protected-socket mechanism.

## Native provider expansion (2026-11-14)

Implemented native `ya-docs`, `mail-docs`, and `cups` provider modules directly in `Providers/`, integrated with `ProviderName`, `--workers_percent`, worker fallback/recovery, server bridge provisioning, DB restoration, and five-second provider counts. `cups` provisions independent worker rooms. `ya-docs` includes in-process Yandex proof-of-work handling. No OpenFlux binary, subprocess, SOCKS sidecar, or OpenFlux runtime dependency is present.

This environment does not contain a Rust toolchain and outbound package installation is unavailable, so the new Rust code could not be validated with `cargo clippy/test/build` locally. Static structure/config/script/archive checks are performed before delivery; GitHub CI remains the compile/type-check gate. The Mail.ru edge requires a permessage-deflate WebSocket offer according to the reference implementation; the current carrier sends that offer, but `tokio-tungstenite 0.28` does not itself implement RFC7692 decompression, so live Mail.ru verification is still required and compressed inbound frames may require a follow-up WebSocket backend change.

# Project status

## Implemented in this source snapshot

- Multi-provider `provider_data` (`vk` / `jazz` / `ya-docs` / `mail-docs` / `cups` / `max`) with a preferred `provider` and fallback order.
- Client `--n` worker pool, optional `--workers_percent` preferred-provider apportionment, per-worker session IDs, health logs and five-second TUN traffic/worker telemetry (including preferred and actual provider splits).
- Worker recovery: preferred-provider retries, fallback-provider cycling, path re-probing on liveness/sustained-RTT degradation and authenticated session/path resumption.
- Server multi-session routing per device so workers do not overwrite one another.
- ACK ranges and RTT diagnostics; congestion control, pacing and bounded retransmission for reliable control. Best-effort TCP/UDP forwarding has no duplicate outer ACK window or pacer.
- Symmetric client/server flowlet scheduling: small UDP pinning, automatic promotion of high-rate UDP to bulk, ~16 KiB bulk striping, and adaptive per-allocation scheduling weights based on ~247 kB/s (~2 Mbit/s).
- Reliable/unreliable transport policy (TCP/UDP default to low-latency unreliable recovery; stale queued unreliable packets are dropped after outages; control traffic can be recovered).
- 1200-byte encrypted datagram budget and best-effort 4 MiB UDP socket buffers.
- Client configuration is passed as `--config tots://...`, `--config-file /path/to/uri`, or explicit CLI fields; OpenWrt service mode reads the URI from a mode-0600 file and atomically publishes runtime status/traffic counters with `--status-file`.
- Shared off-runtime device key derivation, bounded authenticated admission, independent server egress queues and periodic authorization refresh.
- Paced VK credential acquisition with seven-worker credential cohorts, seven-way bounded concurrent worker connection/probing, and independent Jazz room/bridge pools for up to 50 workers; normal startup is not gated on complete-pool health, while `--probe-only` retains the explicit full-pool check.
- Lazy frame sealing preserves the existing 128-packet replay check when data waits behind control packets.
- Delayed ACK-range batching (up to 32 packet IDs / ~2 ms) on client and server, a non-blocking server UDP→TUN ingress hot path with a 16K-packet bounded queue, and reusable TURN send/receive buffers to remove per-datagram allocator churn.

## MAX transport and startup/TUN fixes (2026-11-20)

Added a MAX provider using KometTeam's `kolibri-net` protocol/signaling library and Android-style binary TCP/TLS session: access-token login, call-token exchange, attempted random private group creation, audio self-call setup, best-effort group attachment, VCP decoding, ws2 WebRTC signaling, and TURN/STUN extraction. The provider does not invite contacts. MAX may reject attaching a self-only group call; when that happens it still uses the call's TURN credentials and records `group_call_attached: false`. The supplied `access_token` remains in server `provider_data` and therefore in the config database; derived call/session/turn secrets are kept in memory.

Removed the blocking all-workers-health barrier from normal Android and desktop startup. Worker supervisors connect in the background, and the TUN sender waits on a readiness watch for the first available worker. Android TUN I/O now uses a duplicated non-blocking fd registered with epoll, handles `EAGAIN` asynchronously, reports EOF explicitly, and uses SIGTERM as the Android process shutdown signal. Direct-UDP candidate failure no longer prevents trying TURN. Fixed silent inbound packet drops in Yandex Docs, Mail.ru Docs and Cups queues; tightened the Yandex Engine.IO/Socket.IO handshake; corrected Mail.ru numeric editor IDs and dynamic Origin; normalized Cups websocket URL/Origin and relative metadata URLs.

No live MAX token or Android APK host was available, and this archive has no Rust toolchain. `Cargo.lock` could not be regenerated here; the first normal Cargo build must resolve the new `kolibri-net` git dependency before using `--locked`. Compile/live-provider verification remains outstanding.


## MAX transport rebound to the browser session (2026-12-04)

The MAX provider no longer impersonates the Android application through the Komet protocol. A MAX account that logs in through a desktop browser profile or a phone WebView is now the only login path, which is what MAX itself sees for ordinary users.

`tots-client --max_connect` opens MAX in Google Chrome, Chromium or Microsoft Edge with a dedicated persistent profile (`.la-lune/max-browser`) and drives it over the DevTools protocol, so no Python, .NET or Playwright runtime is required on Windows, macOS or Linux. It waits for the address `https://web.max.ru/-<digits>`, reads the account session (`__oneme_auth` token plus the stored device id) from that page and prints one JSON line with `group_url`, `group_id`, `access_token`, `device_id` and `user_agent`. The result is saved to `.la-lune/max-binding.json` (0600) and reused: the next run reopens the bound group in the same profile, so changing the binding never asks for the login again. LaLune exposes `GET/POST/DELETE /tots/max/binding`; the UI asks "Оставить эту привязку?" and reopens the picker on "Нет" while keeping the session.

`Providers/max.rs` logs in with that session over the MAX web WebSocket (`wss://api.oneme.ru/websocket`, opcodes 6 → 19 → 158), exchanges the call token with `auth.anonymLogin`, starts the call in the *bound* group with `vchat.startConversation`, optionally joins it, and reads `vchat.getConversationParams` for ICE/TURN. No throw-away private group and no anonymous MAX account are created. `MaxPool` shares one login/call generation across workers, and each worker still opens its own TURN allocation. The TURN username timestamp bounds the cached generation's lifetime.

LaLune wires MAX into every platform it ships a ToTS core for: desktop and OpenWrt read `.la-lune/max-binding.json` and inject `provider_data.max`, Android reads the same file from its app directory, and the Android WebView / iOS WKWebView return the identical JSON. `swg-panel` gained `TOTS_MAX=1`, which enables the `max` provider for `POST /api/tots/configs/create` with an operator-supplied `max_binding`.

Verification in this environment: `cargo clippy --workspace --all-targets -- -D warnings` is clean, `cargo test --workspace` passes (core 90, client 37, server 35), and the release client builds. A live MAX login and a 50-worker throughput run still have to be executed on the operator's machine; the local sandbox cannot open a graphical session for the user to type credentials.

## MAX call driven by the logged-in page (2026-12-04, follow-up)

MAX closes a second application socket for the same device, so the provider cannot open its own WebSocket next to the page the user logged in with. The transport now keeps a real MAX page open and asks it:

* desktop: a hidden `--headless=new` Chrome/Chromium/Edge with the persistent profile, controlled over the DevTools protocol;
* phones: a hidden zero-size WebView (Android) or WKWebView (iOS) hosted by the app.

A small bridge is registered with `Page.addScriptToEvaluateOnNewDocument` (before the MAX bundle runs) and wraps `WebSocket`. It keeps the application socket, decodes the binary frames (10-byte header + MessagePack, LZ4 block when the header flag is set) and exposes `window.__totsMax.request(opcode, payload)`. The TURN script then runs entirely inside that page: opcode 158 for the call token, `auth.anonymLogin`, `vchat.startConversation` in the bound group, best-effort `vchat.joinConversation`, and `vchat.getConversationParams` for the ICE/TURN assignment. The Calls API therefore sees the page's own origin, cookies and fingerprint.

Everything happens on one DevTools session: script registrations belong to that session, and disconnecting between "install the bridge" and "ask the page" silently dropped it. The browser is reused through `DevToolsActivePort` (started with `--remote-debugging-port=0`) so a restart attaches instead of fighting the profile lock, and it is kept alive between TURN refreshes.

`--max_connect` re-checks the page address every two seconds and stores the binding in `.la-lune/max-binding.json` (0600); the next run reopens the bound group with the same session.

Phones publish the assignment as `max-turn.json`; the core reads it through `TOTS_MAX_TURN_FILE`, so the Android host does not need a browser inside the core process and the Android WebView stays open but invisible while the tunnel runs.

Measured on the operator's VPS (31.77.148.203) with a real MAX account and the bound group: `--probe-only --n 50` reported **50/50 healthy MAX workers**, both from the operator's machine and from the VPS itself, and `POST /v1/configs` accepted the MAX provider data. A full-throughput run through the tunnel was not completed in this session (the benchmark needs a second host to avoid the client/server loopback on the same box), so no Mbit/s figure is claimed here.

## MAX: account and group stay on the client (2026-12-04)

A MAX config no longer carries an account, and the server never learns the group.

* The MAX session is the one open in the browser profile (desktop) or the app WebView (phones). The provider drives that page over the DevTools protocol; `access_token`, `device_id` and the browser `user_agent` are neither read out nor stored.
* `--max_connect` returns and saves only `group_url` + `group_id`, and its page probe reports just whether a session exists.
* The server's `provider_data.max` is `{}` — it only announces the relay. `POST /v1/configs` stores no group, token or device id, and the panel refuses a request that tries to send one.
* LaLune owns the binding: the «Привязать» button writes `max-binding.json`, and the desktop, Android and OpenWrt argument builders pass `provider_data.max.group_id` when they start the core. The core reads the binding as a fallback when the group is absent.

A config can therefore be shared without handing out a MAX account, and the server cannot see which chat carries the call.

## OpenWrt build target (2026-11-21)

Added a dedicated `tots-openwrt` workspace crate. It is a thin OpenWrt binary
entrypoint over the shared `tots-client` library, so it reuses the same
providers, worker pool, recovery and TUN dataplane instead of maintaining a
fork. The client CLI now supports `--config-file` and an atomic JSON
`--status-file`; Unix shutdown handles SIGTERM for procd. The optional procd
service reads `/etc/tots/config.uri`, creates `tots0`, and writes
`/var/run/tots/status.json`.

`scripts/build-openwrt.sh` uses `cargo-zigbuild` to produce musl binaries for
`aarch64`, `x86_64`, and `armv7`; the release workflow publishes one tarball
per ABI with the binary, init script, sample UCI config and licenses. The ToTS
binary intentionally does not configure firewall/NAT or LAN policy routing;
that remains the router manager's responsibility (LaLune in this integration).
This environment has no Rust/Cargo/Zig toolchain, so target compilation remains
a GitHub Actions gate rather than a locally verified result.

## Validation status

The Sasha baseline recorded a workspace run on 2026-11-12 that passed 109 tests (64 core, 14 client, 31 server), with one Administrator/Wintun test ignored in the ordinary run; Workspace Clippy passed with warnings denied. Jazz SDK checks passed 42 unit tests, two example tests and one doc test; ten provider tests passed. The `--workers_percent`, seven-way startup and ACK hot-path changes in this archive were added after that recorded run. This packaging environment has no Rust toolchain and no live VK/Jazz endpoint, so those new changes are structurally checked here but must still pass GitHub CI and a real throughput run before their speed gain is treated as measured.

Both VK and Jazz have connected 50 independent encrypted workers in earlier bounded Windows runs and returned the Linux server's public IPv4 address. Later starts also timed out with incomplete pools, so repeatable startup is still unresolved. The operator subsequently reported a continuously enabled background VPN, and running WireSock services were observed. Speed measurements are provisional until that additional path is disabled or a ToTS bypass is independently verified. The prior 40 Mbit/s acceptance target was not achieved in the recorded baseline. This revision specifically removes serial startup tails and per-packet ACK/TUN awaits, but no fixed “+10 Mbit/s” improvement is claimed without a clean live benchmark because VK relay capacity, RTT and loss dominate the result.

IPv6 is not transported by the dataplane; the Windows full-tunnel guard now blocks it while connected. Reconnected provider endpoints can still require a client restart because bypass routes are installed from the initial ready-path pool. Permanently exited native bridges are not automatically replaced. Bounded tests do not establish long-duration stability.

## Windows full-tunnel routing fix (2026-11-20)

Windows now enables full-tunnel mode by default unless `--no-tun-default-route` is passed. Wintun is created immediately; before switching system routes, the client waits only for the first healthy worker, not every selected provider group or the complete worker pool. The route plan installs protected `/32` underlay routes, both IPv4 `/1` routes, and an IPv4 `/0` route; the active route table and Wintun adapter state are verified before reporting full-tunnel readiness. The Wintun interface metric is set to 1. Additional provider endpoints are pinned to the captured physical underlay as workers discover them.

While the full tunnel is active, the client snapshots and replaces IPv4 DNS on the selected physical underlay and Wintun with public IPv4 resolvers, then restores the original server lists on normal shutdown. Because the dataplane is IPv4-only, a Windows Defender Firewall outbound rule blocks IPv6 Internet egress using the Windows Firewall `Internet6` address keyword during the session and is removed during normal cleanup. If the process is force-killed, the persistent firewall rule may remain; the README includes the exact elevated-PowerShell cleanup command. A diagnostic PowerShell script reports adapter, route, firewall and DNS state.

This environment has no Rust toolchain and cannot run a Windows/Wintun integration test. The code and scripts were statically inspected, but Windows compilation and live tests on the user's PC remain required before calling the fix verified.

## Windows and Android startup regression fixes (2026-11-21)

Android ToTS now supports explicit TUN descriptor transfer over an abstract AF_UNIX socket with `SCM_RIGHTS`, avoiding Android `ProcessBuilder`'s unreliable inheritance of arbitrary file descriptors. LaLune creates the local server before launching ToTS, sends the `VpnService` descriptor, and only marks the TUN ready after ToTS reports successful epoll registration.

Windows now creates Wintun before waiting for provider health and waits for the first healthy worker rather than one worker per selected provider group. Full-tunnel routes are installed in a batched PowerShell operation; newly discovered provider endpoints are added to the physical underlay escape routes in the background. Removed the unsupported `-AddressFamily` argument from every `Set-DnsClientServerAddress` call, which was the failure shown in the user's log and caused route rollback.

Compilation and live Android/Windows tests remain outstanding because this environment does not have Cargo/Rust, Android SDK/NDK or a Windows host. SCM_RIGHTS semantics were smoke-tested on a local abstract Unix socket; the app-side Android handoff and Windows routing still require device/host verification.

## Windows DNS helper compile fix (2026-11-21)

Moved `restore_dns_script` and `set_ipv4_dns_script` out of the IPv6 PowerShell raw string and back to module scope. They remain gated with `#[cfg(any(windows, test))]`, so the Windows implementation and its unit tests can resolve them. Removed the now-unused `HashSet` import from `tots-client/src/workers.rs`. The source-level checks confirm each helper is defined once, outside the raw PowerShell string, and that `Set-DnsClientServerAddress` calls do not pass the unsupported `-AddressFamily` parameter. A Cargo build/test could not be run in this environment because Rust/Cargo are unavailable.

## Jazz interop, physical egress pinning and long-run stability (2026-11-26)

### Jazz

- Readiness no longer requires TURN credentials. A STUN-only or host-candidate-only
  assignment is a valid media session; gating on a `turn:` URL with username and
  credential made provisioning time out on networks where the media server returns
  none. `MediaCarrier::Audio` now timestamps from the wall clock (`audio` used to
  advance 20 ms of RTP clock per *datagram*, i.e. 4–20× real time under load), RTP
  `marker` is set only on the last fragment of a multi-fragment message, and RTCP is
  drained for the audio carrier as well as the video one.
- A rotated `rtc:config`, an ICE candidate with an unknown target or an
  unsupported transport, a duplicated `rtc:track:published`, and a stale
  `connector_url` no longer tear the session down: the SDK keeps the negotiated
  media, skips unusable candidates and reconnects through a fresh HTTP preconnect.
  Signalling pings now carry `lastPingTimestamp` (RTT was never measured), a single
  missed pong is tolerated, and a zero `pingInterval` is derived from the timeout
  instead of silently disabling pings.
- Route-IP discovery is best effort and never fails a working session, the client
  keeps the previous endpoint set across a failed reconnect, the startup probe
  budget is 10 s for native providers, and the Windows first-route gate uses the
  same `min(45 + 5N, 300)` formula as every other startup wait.
- Server-side bridges retry transient transport errors instead of exiting on the
  first one, expose whether their task finished, and `prune_rooms` re-joins a dead
  Jazz room from its persisted invite. Restored bridges are started only after the
  dataplane has bound its ingress sockets, removing a boot-time bridge death.
- Subscription tracking stops growing at its cap instead of failing the session,
  participant events are not drained before the local identity is known, and the
  reassembler evicts the oldest partial message rather than discarding all of them.

### Physical egress pinning

`Providers/egress.rs` is one policy module compiled into both `tots-core` and the
bundled `jazz-session` crate. The client resolves a real adapter
(`--egress-interface`/`TOTS_EGRESS_INTERFACE`, else the IPv4 default route, always
excluding TUN/TAP/Wintun/VPN/virtual devices) once per process and pins every socket
it opens itself: direct VPS UDP, TURN/UDP allocations, provider HTTP/REST, provider
WebSocket signalling (`Providers/ws.rs`) and Jazz WebRTC media, the last through a
pinned ICE `UDPMux` plus interface/address filters so no ToTS virtual address is ever
advertised. Mechanisms: `SO_BINDTODEVICE` on Linux/Android/Fuchsia,
`IP_BOUND_IF`+index on the macOS family, adapter-address binding on Windows (which
also keeps the existing underlay host routes). Only the client configures the policy,
so `tots-server` keeps binding wildcard listeners; failures are reported once and
never fatal, and `--no-egress-pinning`/`TOTS_EGRESS_DISABLE=1` opt out. OpenWrt gains
a matching `egress_interface` UCI option.

### Long-run stability

- TURN refresh/permission/channel-bind maintenance is driven by a dedicated
  `DatagramPath::keepalive` task in addition to the receive loop, so back-pressure in
  the receive path can no longer let the allocation expire while sends still succeed.
- The client receive loop no longer blocks indefinitely on the TUN inbound queue or
  the ACK batcher (bounded waits with shed-and-count), and every datagram send is
  deadline-bounded, so a stalled provider socket surfaces as a worker failure instead
  of freezing the TUN loop, the health probe and recovery.
- Worker restarts use an aged RTT baseline with an absolute slack floor, six degraded
  ticks and a five-minute rate limit; liveness now requires 25 s of silence. The VK
  credential pool retires its oldest owned call generation instead of failing forever
  at its cap.
- Server TUN read/write loops retry transient errors (`error!` + terminate after 32
  consecutive failures, so systemd restarts instead of leaving a half-dead daemon), a
  transient SQLite error no longer deauthorizes every session of a device, a live
  virtual-IP mapping cannot be hijacked by another device, per-session egress queues
  are 1024 packets, and a stalled bridge is repaired.
- Packet-number comparisons in recovery, ACK tracking and delivery deduplication are
  wrap-aware, so the 32-bit `packet_id` space no longer produces a retransmit storm
  after about 4.3 billion packets; TCP gets a 2 s queue-staleness budget while UDP
  keeps 750 ms; flow-table pressure evicts the oldest quarter instead of clearing all
  flows; and a packet is registered with recovery before its first frame is sent, so a
  failed send is retransmitted instead of lost.

Validation in this revision: `cargo test --workspace` (159 tests) and
`cargo clippy --workspace --all-targets -- -D warnings` pass locally on
rustc 1.100.0, plus `cargo test` in `Providers/jazz-session` (48 unit + 1 doc test).
No live VK/Jazz/MAX endpoint, Windows host or Android device was available here, so
provider interop, Windows source-address pinning and Android `SO_BINDTODEVICE`
behaviour still need a real-network run.
