# captcha-solver

Background VK SmartCaptcha solver for provider bootstrap flows. Apache-2.0; it
does not vendor the GPL reference implementations it was behaviorally derived
from.

`vk-workspace` (VK Teams guest calls) can answer a guest join with
`error_code: 14`. A human would open the challenge page, let the widget run its
proof-of-work and answer a checkbox or slider. This crate performs the same
browser-bundle steps over HTTPS:

1. `GET` the challenge page and read the PoW input, difficulty, widget type and
   settings from `window.init` or the readable/obfuscated constants.
2. Solve `sha256(input + nonce)` until the digest has the requested number of
   leading zero nibbles.
3. `captchaNotRobot.settings`, then `captchaNotRobot.initSession` when the page
   did not already publish the widget type.
4. `captchaNotRobot.componentDone`, then either the checkbox answer (`{}`) or a
   ranked slider answer.
5. `captchaNotRobot.check`; a slider puzzle is decoded from the base64 image and
   each swap prefix is ranked by seam continuity, because the correct picture is
   the one whose tile borders join up.
6. `captchaNotRobot.endSession` and return `success_token`, which the provider
   echoes back with `captcha_sid` / `captcha_ts` / `captcha_attempt`.

Requests go through [`primp`](https://crates.io/crates/primp) so the TLS and
HTTP/2 fingerprints match desktop Chrome; the ordinary `reqwest` stack is
rejected by the bot wall often enough that impersonation is part of the
protocol. `primp 1.3.1` compiles against the `primp-rustls` release it shipped
with, so `Cargo.toml` pins `primp-rustls` to `=0.23.40` and
`primp-tokio-rustls` to `=0.26.5`.

Errors are typed and sanitized: a response body, redirect URL, session token or
account identifier is never logged or returned.

Client sockets can be pinned to the physical underlay like every other provider
socket: `Solver::pinned(address)` sets the local source address that
`Providers/egress.rs` resolved.

Nothing here is requested unless a provider actually receives a captcha
challenge, so an ordinary bootstrap performs no extra network traffic.

```bash
cargo test
```

The tests cover page parsing, form encoding, challenge parsing, slider step
splitting and the retry-field shape; they never contact the network.