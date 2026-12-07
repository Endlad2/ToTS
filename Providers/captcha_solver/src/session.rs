//! Captcha widget session.
//!
//! The flow mirrors what the browser bundle does after it receives a
//! `error_code: 14` challenge: load the landing page for the proof-of-work
//! input, announce the widget, then answer either the checkbox or the slider
//! variant and return the resulting `success_token`.

use crate::error::Error;
use crate::page;
use crate::pow;
use crate::slider;
use base64::{engine::general_purpose::STANDARD, Engine};
use primp::{header, Method};
use rand::Rng;
use serde_json::{json, Value};
use std::time::Duration;
use url::form_urlencoded::Serializer;

const METHOD_API: &str = "https://api.vk.ru/method";
const API_VERSION: &str = "5.131";
const DOMAIN: &str = "vk.ru";
const MAX_CHECK_ATTEMPTS: usize = 12;

pub(crate) async fn solve(
    client: &primp::Client,
    redirect_uri: &str,
    session_token: &str,
) -> Result<String, Error> {
    let html = fetch_page(client, redirect_uri).await?;
    let page = page::parse(&html)?;
    let hash = pow::solve(&page.pow_input, page.difficulty).ok_or(Error::Page)?;
    // A real widget spends a moment on the challenge before answering. An
    // instant response is itself a fingerprint, so keep a small human bias.
    sleep_millis(150, 400).await;
    let session = Session {
        client,
        token: session_token.to_owned(),
        debug_info: page.debug_info.clone(),
        browser_fp: hex::encode(rand::thread_rng().gen::<[u8; 16]>()),
    };
    let base = session.base();
    session.call("captchaNotRobot.settings", &base).await?;
    let domain = query_value(redirect_uri, "domain").unwrap_or_else(|| DOMAIN.to_owned());
    let (mut show_type, mut slider_settings) =
        (page.show_type.clone(), page.slider_settings.clone());
    if show_type.is_empty() {
        let value = session
            .call(
                "captchaNotRobot.initSession",
                &[
                    ("session_token", &session.token),
                    ("domain", &domain),
                    ("lang", "0"),
                ],
            )
            .await?;
        let response = value.get("response");
        show_type = response
            .and_then(|response| response.get("show_captcha_type"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        for setting in response
            .and_then(|response| response.get("content_settings"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if setting.get("type").and_then(Value::as_str) != Some("slider") {
                continue;
            }
            slider_settings = ["settings", "settings_key"]
                .iter()
                .filter_map(|key| setting.get(*key).and_then(Value::as_str))
                .find(|value| !value.is_empty())
                .unwrap_or_default()
                .to_owned();
        }
    }
    let mut rounds = 0usize;
    loop {
        rounds += 1;
        if rounds > 3 {
            return Err(Error::Rejected);
        }
        let solved = match show_type.as_str() {
            "slider" => session.slider(&hash, &slider_settings).await,
            "" | "checkbox" => session.checkbox(&hash).await,
            _ => return Err(Error::Rejected),
        };
        match solved {
            Ok(token) => {
                let _ = session.call("captchaNotRobot.endSession", &base).await;
                return Ok(token);
            }
            Err(Failure::Bot) if show_type != "slider" && !slider_settings.is_empty() => {
                show_type = "slider".to_owned();
            }
            Err(Failure::Bot) => return Err(Error::Rejected),
            Err(Failure::ShowType(next)) => show_type = next,
            Err(Failure::Limit) => return Err(Error::RateLimited),
            Err(Failure::Rejected) => return Err(Error::Rejected),
            Err(Failure::Other(error)) => return Err(error),
        }
    }
}

struct Session<'a> {
    client: &'a primp::Client,
    token: String,
    debug_info: String,
    browser_fp: String,
}

enum Failure {
    Rejected,
    Limit,
    Bot,
    ShowType(String),
    Other(Error),
}

type CheckResult = Result<String, Failure>;

impl Session<'_> {
    fn base(&self) -> Vec<(&str, &str)> {
        vec![
            ("session_token", self.token.as_str()),
            ("domain", DOMAIN),
            ("adFp", ""),
            ("access_token", ""),
        ]
    }

    async fn checkbox(&self, hash: &str) -> CheckResult {
        self.component_done().await?;
        sleep_millis(400, 650).await;
        let answer = STANDARD.encode(b"{}");
        self.check(hash, &answer, "[]", "checkbox").await
    }

    async fn slider(&self, hash: &str, settings: &str) -> CheckResult {
        if settings.is_empty() {
            return Err(Failure::Rejected);
        }
        let content = self
            .call(
                "captchaNotRobot.getContent",
                &[
                    ("session_token", self.token.as_str()),
                    ("domain", DOMAIN),
                    ("adFp", ""),
                    ("access_token", ""),
                    ("captcha_settings", settings),
                ],
            )
            .await
            .map_err(Failure::Other)?;
        let puzzle = slider::parse(&content).map_err(Failure::Other)?;
        let guesses = puzzle.ranked();
        let limit = puzzle.attempts.min(guesses.len()).min(MAX_CHECK_ATTEMPTS);
        if limit == 0 {
            return Err(Failure::Rejected);
        }
        self.component_done().await?;
        for (index, swaps) in guesses.iter().take(limit).enumerate() {
            let answer = STANDARD.encode(json!({ "value": swaps }).to_string());
            let cursor = cursor_path(index + 1, guesses.len());
            match self.check(hash, &answer, &cursor, "slider").await {
                Ok(token) => return Ok(token),
                Err(Failure::Rejected) => continue,
                Err(other) => return Err(other),
            }
        }
        Err(Failure::Rejected)
    }

    async fn component_done(&self) -> Result<(), Failure> {
        let device = device_info();
        self.call(
            "captchaNotRobot.componentDone",
            &[
                ("session_token", self.token.as_str()),
                ("domain", DOMAIN),
                ("adFp", ""),
                ("access_token", ""),
                ("browser_fp", &self.browser_fp),
                ("device", device.as_str()),
            ],
        )
        .await
        .map_err(Failure::Other)?;
        Ok(())
    }

    async fn check(&self, hash: &str, answer: &str, cursor: &str, current: &str) -> CheckResult {
        let value = self
            .call(
                "captchaNotRobot.check",
                &[
                    ("session_token", self.token.as_str()),
                    ("domain", DOMAIN),
                    ("adFp", ""),
                    ("accelerometer", "[]"),
                    ("gyroscope", "[]"),
                    ("motion", "[]"),
                    ("cursor", cursor),
                    ("taps", "[]"),
                    ("connectionRtt", "[]"),
                    ("connectionDownlink", "[]"),
                    ("browser_fp", &self.browser_fp),
                    ("hash", hash),
                    ("answer", answer),
                    ("debug_info", &self.debug_info),
                    ("access_token", ""),
                ],
            )
            .await
            .map_err(Failure::Other)?;
        let response = value
            .get("response")
            .filter(|response| response.is_object())
            .ok_or(Failure::Other(Error::Rejected))?;
        let status = response
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let success = response
            .get("success_token")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let next_type = response
            .get("show_captcha_type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if status.eq_ignore_ascii_case("ok") {
            if success.is_empty() {
                return Err(Failure::Other(Error::Rejected));
            }
            return Ok(success.to_owned());
        }
        if status.eq_ignore_ascii_case("error_limit") {
            return Err(Failure::Limit);
        }
        if status.eq_ignore_ascii_case("bot") {
            return Err(Failure::Bot);
        }
        if !next_type.is_empty() && !next_type.eq_ignore_ascii_case(current) {
            return Err(Failure::ShowType(next_type.to_owned()));
        }
        Err(Failure::Rejected)
    }

    async fn call(&self, method: &str, values: &[(&str, &str)]) -> Result<Value, Error> {
        let endpoint = format!("{METHOD_API}/{method}?v={API_VERSION}");
        let body = encode_form(values);
        let mut headers = header::HeaderMap::new();
        insert(&mut headers, "accept", "*/*");
        insert(
            &mut headers,
            "accept-language",
            "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
        );
        insert(&mut headers, "origin", "https://id.vk.ru");
        insert(&mut headers, "referer", "https://id.vk.ru/");
        insert(&mut headers, "priority", "u=1, i");
        insert(&mut headers, "dnt", "1");
        insert(&mut headers, "sec-fetch-site", "same-site");
        insert(&mut headers, "sec-fetch-mode", "cors");
        insert(&mut headers, "sec-fetch-dest", "empty");
        insert(
            &mut headers,
            "content-type",
            "application/x-www-form-urlencoded",
        );
        let response = self
            .client
            .request(Method::POST, &endpoint)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(|_| Error::Network)?;
        if !response.status().is_success() {
            return Err(Error::Network);
        }
        let bytes = response.bytes().await.map_err(|_| Error::Network)?;
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| Error::Network)?;
        if let Some(error) = value.get("error") {
            return Err(match error.get("error_code").and_then(Value::as_i64) {
                Some(14) => Error::RateLimited,
                _ => Error::Rejected,
            });
        }
        Ok(value)
    }
}

async fn fetch_page(client: &primp::Client, url: &str) -> Result<String, Error> {
    let mut headers = header::HeaderMap::new();
    insert(
        &mut headers,
        "accept",
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    );
    insert(&mut headers, "sec-fetch-dest", "document");
    insert(&mut headers, "sec-fetch-mode", "navigate");
    insert(&mut headers, "sec-fetch-site", "cross-site");
    let response = client
        .request(Method::GET, url)
        .headers(headers)
        .send()
        .await
        .map_err(|_| Error::Network)?;
    if !response.status().is_success() {
        return Err(Error::Network);
    }
    response.text().await.map_err(|_| Error::Network)
}

fn encode_form(values: &[(&str, &str)]) -> String {
    let mut serializer = Serializer::new(String::new());
    for (key, value) in values {
        serializer.append_pair(key, value);
    }
    serializer.finish()
}

fn insert(headers: &mut header::HeaderMap, name: &str, value: &str) {
    if let (Ok(name), Ok(value)) = (
        header::HeaderName::from_bytes(name.as_bytes()),
        header::HeaderValue::from_str(value),
    ) {
        headers.insert(name, value);
    }
}

fn query_value(uri: &str, key: &str) -> Option<String> {
    let query = url::Url::parse(uri).ok()?.query()?.to_owned();
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
}

fn device_info() -> String {
    // Shape of the browser `device` fingerprint the widget expects. Values are
    // ordinary desktop defaults; no real device data is collected.
    json!({
        "screenWidth": 1920,
        "screenHeight": 1080,
        "screenAvailWidth": 1920,
        "screenAvailHeight": 1040,
        "innerWidth": 1920,
        "innerHeight": 970,
        "devicePixelRatio": 1,
        "language": "ru-RU",
        "languages": ["ru-RU", "ru", "en-US", "en"],
        "webdriver": false,
        "hardwareConcurrency": 8,
        "notificationsPermission": "default"
    })
    .to_string()
}

/// Synthetic pointer trace: a short idle, a curved approach and a settle. The
/// slider answer is a drag distance, and a widget that receives no cursor
/// telemetry looks automated.
fn cursor_path(candidate: usize, total: usize) -> String {
    let total = total.max(1);
    let candidate = candidate.clamp(1, total);
    let mut rng = rand::thread_rng();
    let start = (570 + rng.gen_range(0..40), 875 + rng.gen_range(0..30));
    let span = (total.saturating_sub(1)).max(1) as i32;
    let target = (
        734 + (937 - 734) * (candidate - 1) as i32 / span + rng.gen_range(-5..5),
        655 + rng.gen_range(0..14),
    );
    let mut points: Vec<(i32, i32)> = Vec::with_capacity(32);
    for _ in 0..rng.gen_range(1..4) {
        points.push((
            start.0 + rng.gen_range(-2..3),
            start.1 + rng.gen_range(-2..3),
        ));
    }
    let steps = rng.gen_range(2..5);
    for step in 1..=steps {
        let time = step as f64 / (steps + 1) as f64;
        let x = f64::from(start.0) + f64::from(target.0 - start.0) * time;
        let y = f64::from(start.1) + f64::from(target.1 - start.1) * time
            - 18.0 * (std::f64::consts::PI * time).sin();
        let jitter = ((1.0 - time) * 6.0) as i32 + 1;
        points.push((
            x.round() as i32 + rng.gen_range(-jitter..=jitter),
            y.round() as i32 + rng.gen_range(-jitter..=jitter),
        ));
    }
    for step in 1..=rng.gen_range(4..8) {
        let time = step as f64 / 6.0;
        let previous = *points.last().unwrap_or(&start);
        points.push((
            previous.0
                + (time * f64::from(target.0 - previous.0)).round() as i32
                + rng.gen_range(-2..3),
            previous.1
                + (time * f64::from(target.1 - previous.1)).round() as i32
                + rng.gen_range(-2..3),
        ));
    }
    for _ in 0..rng.gen_range(3..8) {
        points.push((
            target.0 + rng.gen_range(-3..4),
            target.1 + rng.gen_range(-3..4),
        ));
    }
    let json: Vec<Value> = points
        .into_iter()
        .map(|(x, y)| json!({"x": x, "y": y}))
        .collect();
    Value::Array(json).to_string()
}

async fn sleep_millis(minimum: u64, maximum: u64) {
    let span = maximum.saturating_sub(minimum);
    let delay = minimum
        + if span == 0 {
            0
        } else {
            rand::thread_rng().gen_range(0..=span)
        };
    tokio::time::sleep(Duration::from_millis(delay)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_encoding_preserves_order_and_escaping() {
        // WHATWG form serialization, i.e. exactly what a browser produces.
        let body = encode_form(&[("a", "x y*~"), ("b", "тест")]);
        assert_eq!(body, "a=x+y*%7E&b=%D1%82%D0%B5%D1%81%D1%82");
    }

    #[test]
    fn cursor_trace_has_a_human_shape() {
        let path: Value = serde_json::from_str(&cursor_path(2, 5)).unwrap();
        assert!(path.as_array().unwrap().len() >= 10);
    }

    #[test]
    fn domain_comes_from_the_redirect_uri() {
        assert_eq!(
            query_value(
                "https://id.vk.ru/captcha?session_token=x&domain=vk.com",
                "domain"
            )
            .as_deref(),
            Some("vk.com")
        );
        assert!(query_value("not a url", "domain").is_none());
    }
}
