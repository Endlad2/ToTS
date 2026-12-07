# AGENT.MD — ToTS architecture contract

This file records the architecture and ownership rules for repository changes.

## Workspace and ownership

Keep exactly five workspace crates:

1. `tots-core`: original packet protocol, AEAD, replay protection, fragmentation, flow control, provider interfaces and transport paths. No UI or server-storage dependencies.
2. `tots-client`: desktop CLI/config loading, TUN integration and owned Windows route/DNS changes.
3. `tots-android`: Android CLI worker binary. It mirrors client worker/provider behavior but consumes a `VpnService` TUN fd and never owns Android route/DNS policy.
4. `tots-ios`: C ABI/static library calling core logic for a NetworkExtension host.
5. `tots-server`: SQLite, management API, Linux TUN, provider-room bridges and system integration.

Provider adapters live in top-level `Providers/` and are included by `tots-core/src/providers/mod.rs`. `Providers/jazz-session` is the bundled MIT path dependency, excluded from workspace membership. Preserve its license and attribution when redistributing source or binaries. `Providers/mine-turns` (credential validation) and `Providers/captcha_solver` (VK SmartCaptcha solving) are Apache-2.0 path dependencies that are also excluded from workspace membership and must stay free of workspace-only dependencies. Workspace/Jazz Rust-version metadata is `1.89`; stable `1.99.1` was tested. Retain `webrtc-ice 0.17.2`: `Providers/jazz-session/Cargo.toml` pins it exactly so builds that must refresh the stale workspace lock still keep the known-good relay behavior. Version 0.17.3 applies a 100 ms STUN write deadline to relay writes that may still be awaiting a TURN CreatePermission round trip. A physical-network A/B changing only ICE restored both Jazz PeerConnections; keep this lock until upstream makes TURN permission setup cancellation-safe.

## Packet flow

Client TUN → stable five-tuple classifier → `FlowScheduler` → per-worker `SessionEngine` → congestion/pacing/recovery → encrypted ToTS datagram → worker `DatagramPath` → server authenticated multi-session dataplane → symmetric `FlowScheduler` → server TUN → Internet. Small UDP stays pinned for latency; bulk TCP/UDP rotates only at flowlet boundaries.

Keep separate UDP ingress ports:

- `webrtc_port` (default 7800): direct/provider-assisted UDP path; this path itself is not a PeerConnection.
- `turn_port` (default 7801): provider-relayed ingress, also used locally by the Jazz room bridge.

VK TURN/UDP requires the 12-byte RTP envelope from `transport/rtp.rs` around encrypted ToTS bytes. The server recognizes RTP-wrapped packets and still accepts raw ToTS packets. Jazz uses a real WebRTC RTP media session and bridges its recovered datagrams to the existing server ingress; do not duplicate the packet codec, encryption or TUN routing there.

Long-run stability invariants: TURN allocation maintenance must be driven by an independent task as well as by the receive loop (`DatagramPath::keepalive`), because a receive loop blocked on a full downstream queue otherwise lets the allocation expire while sends still "succeed". The client receive path must never block the TUN writer or the ACK batcher for long, every datagram send is deadline-bounded, and a worker restart for RTT degradation must use an aged baseline with rate limiting. Server TUN read/write loops and per-device authorization refreshes must retry transient errors instead of exiting or deauthorizing every session. Packet-number comparisons in recovery, ACK tracking and delivery deduplication must be wrap-aware for the 32-bit `packet_id` space.

Each worker probes healthy candidates and selects by measured RTT. Retry probes every 500 ms with fresh authenticated sequence numbers under the client's overall three-second deadline; packet loss or malformed replies must not reset that deadline. A five-second liveness probe detects dead paths; sustained severe RTT degradation also restarts the worker so direct/WebRTC-side and TURN candidates are re-probed. Reconnect keeps the SessionEngine/sequence space so the first authenticated datagram can immediately rebind the server route (0-RTT-like path resumption). `--relay-only` excludes direct VPS/WebRTC-side UDP; `--probe-only` verifies that at least one worker is healthy without TUN. Native Jazz connections use the same `DatagramPath` boundary.

## Provider and session contract

`Provider::bootstrap` returns provider-neutral TURN/STUN/signalling data. `Provider::connect_native` optionally returns an owned `Arc<dyn DatagramPath>`. Each path supplies its provider endpoint `route_ips` and an asynchronous `close` operation.

- `Providers/vk.rs`: anonymous call bootstrap, optional call creation, ICE/TURN acquisition and provider cleanup.
- `Providers/workspace.rs`: VK WorkSpace (VK Teams) guest-call bootstrap. A guest invitation link is enough: guest session → call-service token → anonymous join → TURN assignment. No account, cookie or token is configured. One guest join backs a worker cohort and is cached for a few minutes; `WorkspacePool` drops the cache when a worker could not use the assignment.
- `Providers/captcha_solver`: dedicated VK SmartCaptcha solver used when a provider flow answers `error_code: 14`. It impersonates desktop Chrome through `primp` (pinned to the `primp-rustls` release `primp 1.3.1` was built against), solves the page proof-of-work and answers the checkbox or slider widget. Errors are sanitized: never return or log a challenge body, redirect URL or session token.
- `tots-core/src/providers/turn_workers.rs`: the single worker-to-credential policy for TURN relays. Every TURN worker owns one allocation, socket and session; one credential backs a bounded cohort of workers. The cohort size travels with the bootstrap (`ProviderBootstrap::workers_per_credential`), because it is the relay's quota: 27 for the documented coturn deployment, 20 for a live VK WorkSpace guest assignment (measured; the 21st allocation gets `486`). `vk-workspace` accepts a `workers_per_credential` override (1–64). Do not turn this back into one global constant.
- `Providers/jazz.rs`: `create_room`, `join_room`, `preconnect`, native client connection, endpoint discovery and session ownership.
- `Providers/jazz-session`: guest room/signalling/WebRTC implementation, including `preconnect_call` and `join_preconnected`.

Jazz provisioning HTTP may run on the VPS while the PC connects directly to Jazz WSS/media. SSH carries setup/configuration only, never VPN data. The public RTP keepalive marker is filtered before returning ToTS datagrams. Abort its task and close the call on setup failure, normal close and drop.

The client waits for media readiness and a remote track; server room creation waits only for media readiness so a room can exist before a client joins. Keep sessions alive while their paths are in use.

Match current Jazz signalling: publish microphone audio with `muted:false`. Discover remote AUDIO track SIDs from `rtc:join.join.otherParticipants` and `rtc:participants:update.update.participants`; skip the local identity, deduplicate subscriptions, and unsubscribe muted tracks. Bound subscription state. Send the confirmed `rtc:track:subscription:change` command rather than relying on automatic subscription.

`provider_data` is provider-keyed JSON: `{"vk": {...}, "jazz": {...}}`. `provider` names the preferred provider; additional keys are fallbacks. `vk-workspace` takes `call_links` (one to eight `https://calls.myteam.mail.ru/join/<code>` invitations) and needs no account data. `mine-turns` takes operator TURN credentials for an optional self-hosted relay. VK requires `vk_call_links` or `vk_token`; explicit `ice_servers` supplements bootstrap. `jazz: {}` makes the API create a room, and optional `join_link` joins an existing room. The API inserts the invite and secret `connector_url` into `provider_data.jazz`. Legacy flat single-provider rows are accepted only as a migration path.

`--n` controls 1..256 independent client workers. `--workers_percent` optionally apportions each slot's *preferred* configured provider (values sum to 100); the rest of the configured providers remain that slot's failover order. Omitting it keeps primary-first behavior. Every worker gets a distinct `session_id`; the server stores multiple sessions per `device_id` and schedules return traffic without the old last-route-wins conflict. Do not replace flowlet scheduling with permanent 5-tuple pinning: bulk traffic must be able to use multiple healthy sessions, while small UDP must remain sticky unless its measured short-window load exceeds one worker-class capacity. A failed worker retries its preferred provider first, then configured fallbacks, then cycles back. Do not make workers share a SessionEngine.

Derive the Argon2 device key once, off the async runtime, and reuse it across independent SessionEngines. Server admission must authenticate before registering a bounded session; key derivation must not block shared UDP ingress. Keep per-session bounded outbound queues and independent pacing/recovery tasks. Congestion credit may prefer a worker at a new flowlet boundary; it does not make a live worker disappear midway through a flowlet. Established server sessions revalidate device authorization every ten seconds.

VK bootstrap is single-flight and generations remain spaced by three seconds, but one generation may lease credentials to up to seven worker allocations. Each leased worker still owns a distinct UDP socket, TURN allocation and SessionEngine. Connection/probe setup is bounded to seven workers concurrently and candidates inside one worker are probed concurrently. Retrying rotates endpoints; generation fetches rotate supplied call links. Repeated flood failures back off up to five minutes. Cleanup owns created calls at pool level, after workers stop. Jazz API input `worker_count` is 1..50 (default 1). Persist ordered `worker_rooms` with distinct invite/connector pairs; legacy fields alias slot zero. Because every slot may fail over to Jazz, provision `worker_count >= --n` whenever Jazz is in a multi-provider config. Provision at most four rooms concurrently, with at most three attempts per room; roll back every opened bridge on failure. Restore, revoke, replacement and expiry operate on the complete pool. A one-room legacy config supports one Jazz worker. Client startup waits for all requested workers before installing full-tunnel routes, within `min(45 + 5*N, 300)` seconds.

Best-effort TCP/UDP forwarding bypasses the outer ACK credit and pacing budget; inner transports retain congestion control. Bound its queues and keep at most 512 payload-free ACK diagnostic samples per worker. Range ACKs are delayed only briefly (currently up to 2 ms) and batched (currently up to 32 packet IDs) so RX hot paths do not await one transport ACK send per IP packet. On the server, UDP ingress must not await a TUN enqueue for every packet; use the bounded ingress queue and keep probe/control replies explicit. TURN datapaths reuse send/receive packet buffers; do not reintroduce per-datagram large receive allocations. Reliable control retains congestion control, pacing, loss recovery and retransmission. Neither mode changes AEAD or replay checks. Prepare plaintext frames locally, wait for any reliable send credit, then seal immediately before each send so intervening ACKs cannot age a queued sequence out of the replay window.

## Android API floor

Keep Android native builds at API level 24 or newer. The current WebRTC networking stack enumerates interfaces through bionic `getifaddrs`/`freeifaddrs`; Android exposes those symbols from API 24. `scripts/build-android.sh` intentionally rejects lower API levels. CI and release builds must not override this floor.

## Android packaging contract

`tots-android` is a normal executable target, not a `cdylib`. Android Rust targets produce PIE/ET_DYN executables; release packaging renames that completed executable to `libtots.so` so an APK can keep it under `jniLibs/<abi>/`. Do not convert it into a shared-library entrypoint unless the app integration model is intentionally changed.

Cargo build scripts execute before their package artifact exists. `tots-android/build.rs` therefore has two explicit modes: Cargo mode only emits Android linker metadata; standalone mode (compiled and launched by `scripts/build-android.sh`) runs the cross build and moves the final `tots-android` executable to `dist/android/<abi>/libtots.so`. Keep the standalone invocation guarded by the absence of `OUT_DIR` so it never recursively invokes Cargo from Cargo's own build-script execution.

Keep `tots-android/src/bootstrap.rs` and `tots-android/src/workers.rs` behavior synchronized with the desktop equivalents unless an Android-specific divergence is explicitly documented. The Android host owns `VpnService.Builder`, route/DNS policy and app/UID exclusion/protection. Prefer `--tun-fd-socket` and `SCM_RIGHTS` for the Android TUN handoff because `ProcessBuilder` may close arbitrary inherited descriptors; `--tun-fd` is only for launchers that guarantee inheritance. ToTS takes ownership of the received descriptor. The host must configure the TUN with the same virtual IPv4 and MTU as the ToTS config. For full-tunnel use, prevent ToTS's own provider sockets from looping back through the VPN (for example by excluding the hosting package/UID or using an equivalent protected-socket strategy).

## Storage and lifecycle

`tots-server/src/db.rs` owns SQLite. The default database is `/var/lib/tots/tots.db`; preserve it and `/etc/tots/server.env` on upgrades. The management API defaults to loopback.

Persist Jazz invites in provider data. Restart restores active rooms. Revoke or provider replacement closes the previous bridge; periodic expiry maintenance closes expired room bridges. Each bridge owns its task and native path. Serialize lifecycle changes so a delayed restore cannot replace a newer configuration.

### Physical egress pinning

Every socket the *client* opens for itself — direct VPS UDP, TURN/UDP allocations, provider HTTP/REST, provider WebSocket signalling and the WebRTC/ICE media sockets — must leave through the resolved physical adapter, never through the full-tunnel default route. `Providers/egress.rs` is the single policy module; it is compiled into `tots-core` *and* (via `#[path]`) into the bundled `jazz-session` crate, so both halves of the provider stack share one interface. `Providers/ws.rs` is the WebSocket helper built on it.

Rules that must not regress:

- Resolution order: `--egress-interface` / `TOTS_EGRESS_INTERFACE`, then the IPv4 default route. Known virtual adapters (`tun*`, `tots*`, `wg*`, `utun*`, `docker*`, `veth*`, `br-*`, `tailscale*`, `Wintun`, ...) are never selected, and the ToTS TUN index/name must never be the underlay.
- Only the client calls `egress::configure`. `tots-server` must keep binding wildcard listeners, so it never configures the policy and `bind_udp` stays unpinned there. Use `bind_udp_pinned`/`connect_udp_pinned` for client-side outbound sockets.
- Mechanism: `SO_BINDTODEVICE` on Linux/Android/Fuchsia (`CAP_NET_RAW`); `IP_BOUND_IF` plus `TOTS_EGRESS_INTERFACE_INDEX` on the macOS family; adapter-address binding (`TOTS_EGRESS_ADDRESS` or the captured underlay address) on Windows, which has no device-bind socket option.
- ICE must use a pinned `UDPMux` (`Providers/jazz-session/src/icemux.rs`) plus an interface filter, because `webrtc-rs` otherwise binds wildcard sockets that follow the default route. The ToTS virtual address is never an ICE candidate.
- Pinning failure is reported once and is never fatal: an unprivileged client must still run (an Android app may rely on `VpnService.protect` instead). `--no-egress-pinning` / `TOTS_EGRESS_DISABLE=1` disable it explicitly.

The desktop and Android clients accept a server-issued URI with `--config tots://...` or explicit CLI fields; neither loads secret configuration from a local config file. Windows `--tun-default-route` uses a guard that owns only its route/DNS changes. Capture the Windows physical IPv4 underlay **before opening Wintun**, then pin every currently known VPS/provider IPv4 endpoint through that captured interface/gateway before installing the two full-tunnel `/1` routes. Automatic discovery must reject known TUN/TAP/Wintun/VPN/virtual adapters and prefer hardware adapters without depending solely on `Get-NetAdapter -Physical`; `TOTS_PHYSICAL_IFINDEX` is the explicit operator override and must be validated. Never allow the selected underlay index to equal the ToTS TUN index. Android has no equivalent route flag: the APK `VpnService` establishes/configures the TUN and passes its descriptor through `--tun-fd-socket` using `SCM_RIGHTS` (or inherited `--tun-fd` only when guaranteed by the launcher). Normal exit, Ctrl+C and `--run-for-seconds` perform cleanup. Do not claim cleanup after force-killing a process. IPv6 routes are not managed; TURN over TCP and TURN/TLS (TLS over TCP) are not implemented. TURN over DTLS is implemented and is the `turns:` path.

## Security invariants

- Never send the config password or derived key as transport payload.
- AEAD-protect all ToTS `Frame` bytes before they leave a process.
- Keep UUID/session/sequence envelope metadata authenticated; enforce replay checks before applying packets to TUN.
- Do not log passwords, config URIs, invites, connector tokens, TURN credentials, VK tokens or decrypted packet bytes.
- Use static/sanitized provider errors; provider response bodies and URLs can contain secrets.
- Keep management API exposure and bearer-token configuration explicit.
- Bound queues, maps, fragmentation and reassembly for untrusted input.

## File map

| File | Responsibility |
| --- | --- |
| `tots-core/src/config.rs` | Public config and URI codec |
| `tots-core/src/crypto.rs`, `protocol/` | Key derivation, AEAD, original frame/envelope format |
| `tots-core/src/fragment.rs`, `reassembly.rs`, `flow.rs` | Safe datagram sizing, bounded reassembly, five-tuple associations and reliability classification |
| `tots-core/src/recovery.rs` | Congestion window, pacing, RTT, ACK processing, loss detection and bounded retransmission |
| `tots-core/src/flow.rs` | Five-tuple classification, small-UDP pinning, ~16 KiB bulk flowlets and adaptive ~2 Mbit/s-per-allocation scheduling weights |
| `tots-core/src/session.rs` | Per-worker packet engine, ACK-range tracking and replay/delivery deduplication |
| `tots-core/src/transport/` | Datagram paths, tuned UDP sockets, STUN/TURN, RTP envelope and probes |
| `tots-client/src/main.rs`, `tun_io.rs`, `workers.rs`, `routes.rs` | Desktop client lifecycle, TUN, worker pool/failover and Windows routing |
| `tots-client/src/max_connect.rs` | `--max_connect`: opens MAX in Chrome/Chromium/Edge over the DevTools protocol with a persistent profile, returns the bound group + account session JSON and saves it for reuse |
| `Providers/egress.rs`, `Providers/ws.rs` | Shared physical-egress policy (device/address pinning, underlay detection) and the WebSocket handshake over a pinned socket; included by `tots-core` and `jazz-session` |
| `Providers/workspace.rs`, `Providers/captcha_solver/` | VK WorkSpace guest-call TURN bootstrap and the `primp`-based SmartCaptcha solver it uses on `error_code: 14` |
| `tots-core/src/providers/turn_workers.rs` | Provider-neutral worker cohort ↔ TURN credential mapping and per-worker allocation opening |
| `Providers/jazz-session/src/icemux.rs` | Pinned ICE `UDPMux` plus candidate interface/address filters for Jazz media |
| `tots-android/src/main.rs`, `tun_io.rs`, `workers.rs`, `bootstrap.rs` | Android executable lifecycle, inherited `VpnService` TUN fd and the mirrored worker/provider pool |
| `tots-android/build.rs`, `scripts/build-android.sh` | Android cross-build and post-link executable rename to APK-safe `libtots.so` |
| `tots-ios/src/lib.rs` | NetworkExtension C ABI |
| `tots-server/src/api.rs`, `db.rs`, `bridge.rs`, `dataplane.rs` | Config lifecycle, persistence, provider bridge and UDP/TUN routing |
| `scripts/`, `systemd/` | Installation, Linux NAT and service integration |

Keep public structs serde-compatible unless the config protocol version changes. Test wire formats, config/lifecycle changes and route ownership at their actual boundaries. Record current multi-worker provider evidence in `docs/THROUGHPUT-RESULTS.md`; `docs/TEST-RESULTS.md` preserves earlier single-worker evidence. A direct UDP probe or unit test does not prove provider VPN egress. Keep release packaging reproducible: GitHub Actions publishes the Linux server, desktop clients, Android arm64-v8a/armeabi-v7a/x86_64 client assets and OpenWrt aarch64/x86_64/armv7 musl binaries, while source archives keep instructions, reports and licenses. A PR is not required for local source delivery.


## Native document/room providers

- `Providers/ya_docs.rs`: direct Yandex Docs Socket.IO/WebSocket carrier, cookie jar, redirect handling, in-process `showcaptchafast` PoW, cursor datagrams, per-worker URL selection.
- `Providers/mail_docs.rs`: direct Mail.ru public Docs metadata + Socket.IO/WebSocket carrier and cursor datagrams; accepts bare/full public links.
- `Providers/cups.rs`: direct Cups.online room authorization + Centrifugo RPC carrier. `tots-server` provisions independent room IDs for worker pools.
- `Providers/max.rs`: MAX calls transport. The account session and the group come from `tots-client --max_connect` (browser/WebView), never from an anonymous MAX account; the provider logs in over the MAX web WebSocket (opcode 6/19/158), exchanges the call token at `calls.okcdn.ru` and reads ICE/TURN for the bound group. `MaxPool` shares one login/call generation across workers. Do not reintroduce the Komet Android-protocol client: it is a different, easily banned login path.
- `Providers/native_channel.rs`: shared bounded channel-backed `DatagramPath` used by native WebSocket/Centrifugo carriers.
- `tots-server/src/api.rs`: owns provisioning/restoration/cleanup of server-side native bridges. A provider present as fallback is still provisioned because any worker can migrate to it.
- `tots-client/src/workers.rs`: maps `--workers_percent` to preferred providers and selects worker-specific room/URL data; fallback remains per worker.

Provider data is keyed by canonical names `vk`, `jazz`, `ya-docs`, `mail-docs`, `cups`, `max`, `telemost`, `wb-chat`, `vk-workspace`, `mine-turns`. Do not introduce OpenFlux CLI flags, subprocesses, SOCKS proxies, or GPL source into the Apache-2.0 workspace. Protocol behavior may be reimplemented clean-room from public/network behavior, but code must remain independent.
