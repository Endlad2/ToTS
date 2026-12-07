//! Background VK SmartCaptcha solver for provider bootstrap flows.
//!
//! Providers that join an anonymous call can be answered with
//! `error_code: 14` and a captcha challenge. A human would open the challenge
//! page, let the widget run its proof-of-work and answer a checkbox or slider.
//! This crate performs the same browser bundle steps over HTTPS: it requests
//! the page, solves the hashcash challenge, announces the widget, answers it
//! and returns the `success_token` that the provider must echo back.
//!
//! Requests use [`primp`] so the TLS/HTTP2 fingerprint matches a desktop
//! Chrome build; the plain `reqwest` stack is rejected by the bot wall often
//! enough that impersonation is part of the protocol, not an optimization.
//!
//! The solver deliberately never logs or returns response bodies, redirect
//! URLs or session tokens. Callers only see the typed [`Error`].

mod error;
mod page;
mod pow;
mod session;
mod slider;

pub use error::Error;

use serde_json::Value;
use std::{net::IpAddr, time::Duration};

/// Hosts that may legitimately host a VK captcha challenge page.
const ALLOWED_HOSTS: [&str; 6] = [
    "id.vk.ru",
    "vk.ru",
    "vk.com",
    "myteam.mail.ru",
    "vmailru.net",
    "vk.me",
];

/// Parsed `error_code: 14` challenge.
#[derive(Clone, Debug, Default)]
pub struct Challenge {
    pub redirect_uri: String,
    pub session_token: String,
    pub captcha_sid: String,
    pub captcha_ts: String,
    pub captcha_attempt: String,
}

impl Challenge {
    /// Extracts a challenge from a provider error body.
    ///
    /// Both a top-level error object and a nested `{"error": {...}}` envelope
    /// are accepted, because provider APIs wrap errors inconsistently.
    pub fn from_json(value: &Value) -> Result<Self, Error> {
        let object = match value.get("error").filter(|error| error.is_object()) {
            Some(error) => error,
            None if value.is_object() => value,
            None => return Err(Error::Challenge),
        };
        let code = object
            .get("error_code")
            .and_then(Value::as_i64)
            .unwrap_or_default();
        if code != 14 {
            return Err(Error::Challenge);
        }
        let redirect_uri = text(object.get("redirect_uri"));
        let session_token = query(&redirect_uri, "session_token").unwrap_or_default();
        if !is_allowed_url(&redirect_uri) || session_token.is_empty() {
            return Err(Error::Challenge);
        }
        Ok(Self {
            redirect_uri,
            session_token,
            captcha_sid: text(object.get("captcha_sid")),
            captcha_ts: text(object.get("captcha_ts")),
            captcha_attempt: text(object.get("captcha_attempt")),
        })
    }

    /// Form fields a provider adds to its original request when retrying with a
    /// solved captcha.
    pub fn retry_fields(&self, success_token: &str) -> Vec<(String, String)> {
        let mut fields = vec![
            ("success_token".to_owned(), success_token.to_owned()),
            ("captcha_key".to_owned(), String::new()),
            ("is_sound_captcha".to_owned(), "0".to_owned()),
        ];
        for (name, value) in [
            ("captcha_sid", &self.captcha_sid),
            ("captcha_ts", &self.captcha_ts),
            ("captcha_attempt", &self.captcha_attempt),
        ] {
            if !value.is_empty() {
                fields.push((name.to_owned(), value.clone()));
            }
        }
        fields
    }
}

/// True when the body is a `error_code: 14` captcha answer.
pub fn is_captcha(value: &Value) -> bool {
    Challenge::from_json(value).is_ok()
}

/// Solver bound to one impersonated browser client.
pub struct Solver {
    client: primp::Client,
}

impl Solver {
    /// Creates a solver whose HTTPS fingerprint impersonates desktop Chrome.
    pub fn new() -> Result<Self, Error> {
        Self::build(None)
    }

    /// Creates a solver whose sockets leave through `local`, so captcha traffic
    /// can be pinned to the physical interface like every other provider socket.
    pub fn pinned(local: IpAddr) -> Result<Self, Error> {
        Self::build(Some(local))
    }

    fn build(local: Option<IpAddr>) -> Result<Self, Error> {
        let mut builder = primp::ClientBuilder::new()
            .impersonate(primp::Impersonate::Chrome)
            .impersonate_os(primp::ImpersonateOS::Windows)
            .timeout(Duration::from_secs(25))
            .connect_timeout(Duration::from_secs(10))
            .cookie_store(true);
        if let Some(local) = local {
            builder = builder.local_address(local);
        }
        let client = builder.build().map_err(|_| Error::Network)?;
        Ok(Self { client })
    }

    /// Solves `challenge` and returns the `success_token` to retry with.
    pub async fn solve(&self, challenge: &Challenge) -> Result<String, Error> {
        if !is_allowed_url(&challenge.redirect_uri) || challenge.session_token.is_empty() {
            return Err(Error::Challenge);
        }
        session::solve(
            &self.client,
            &challenge.redirect_uri,
            &challenge.session_token,
        )
        .await
    }
}

fn is_allowed_url(raw: &str) -> bool {
    let Ok(url) = url::Url::parse(raw) else {
        return false;
    };
    if url.scheme() != "https" || url.port().is_some() || !url.username().is_empty() {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    ALLOWED_HOSTS.iter().any(|allowed| {
        host.eq_ignore_ascii_case(allowed)
            || host
                .to_ascii_lowercase()
                .strip_suffix(allowed)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

fn query(raw: &str, key: &str) -> Option<String> {
    let url = url::Url::parse(raw).ok()?;
    let query = url.query()?.to_owned();
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
}

fn text(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(value)) => value.clone(),
        Some(Value::Number(value)) => value.to_string(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn body() -> Value {
        json!({
            "error": {
                "error_code": 14,
                "captcha_sid": "12345",
                "captcha_ts": "1700000000",
                "captcha_attempt": "2",
                "redirect_uri": "https://id.vk.ru/captcha?session_token=abc&domain=vk.ru"
            }
        })
    }

    #[test]
    fn parses_a_nested_challenge() {
        let challenge = Challenge::from_json(&body()).unwrap();
        assert_eq!(challenge.session_token, "abc");
        assert_eq!(challenge.captcha_sid, "12345");
        assert_eq!(challenge.captcha_attempt, "2");
        assert!(is_captcha(&body()));
    }

    #[test]
    fn rejects_other_errors_and_foreign_redirects() {
        assert!(Challenge::from_json(&json!({"error": {"error_code": 5}})).is_err());
        assert!(
            Challenge::from_json(&json!({"error": {"error_code": 14, "redirect_uri": "https://evil.example/captcha?session_token=abc"}}))
                .is_err()
        );
        assert!(
            Challenge::from_json(&json!({"error": {"error_code": 14, "redirect_uri": "http://id.vk.ru/captcha?session_token=abc"}}))
                .is_err()
        );
    }

    #[test]
    fn retry_fields_echo_the_challenge() {
        let fields = Challenge::from_json(&body())
            .unwrap()
            .retry_fields("token-value");
        assert!(fields.contains(&("success_token".to_owned(), "token-value".to_owned())));
        assert!(fields.contains(&("captcha_sid".to_owned(), "12345".to_owned())));
    }

    #[test]
    fn accepts_subdomains_of_allowed_hosts_only() {
        assert!(is_allowed_url("https://id.vk.ru/captcha?session_token=a"));
        assert!(is_allowed_url("https://calls.myteam.mail.ru/join/abc"));
        assert!(!is_allowed_url("https://vk.ru.evil.example/captcha"));
        assert!(!is_allowed_url("https://id.vk.ru:8443/captcha"));
    }
}
