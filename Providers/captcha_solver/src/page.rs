//! Parsing of the captcha landing page.
//!
//! The page ships its widget state inline. Three shapes are known:
//! a readable `const powInput = "..."` / `const difficulty = N` pair, an
//! obfuscated `("<token>", N, "pow_timeout")` call, and the `window.init`
//! JSON object that lists the widget settings. The parser accepts whichever is
//! present instead of depending on one exact bundle revision.

use crate::error::Error;

/// Widget state recovered from the landing page.
#[derive(Debug)]
pub(crate) struct Page {
    pub pow_input: String,
    pub difficulty: usize,
    pub show_type: String,
    pub slider_settings: String,
    pub debug_info: String,
}

/// Highest PoW difficulty we are willing to brute force (hex nibbles).
const MAX_DIFFICULTY: usize = 8;
const DEFAULT_DIFFICULTY: usize = 4;

#[derive(Default, serde::Deserialize)]
struct Init {
    #[serde(default)]
    data: InitData,
}

#[derive(Default, serde::Deserialize)]
struct InitData {
    #[serde(default)]
    show_captcha_type: String,
    #[serde(default)]
    captcha_settings: Vec<InitSetting>,
}

#[derive(Default, serde::Deserialize)]
struct InitSetting {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    settings: String,
    #[serde(default)]
    settings_key: String,
}

pub(crate) fn parse(html: &str) -> Result<Page, Error> {
    let init: Option<Init> = window_init(html).and_then(|raw| serde_json::from_str(&raw).ok());
    let (mut pow_input, mut difficulty) = pow_settings(html);
    let mut show_type = String::new();
    let mut slider_settings = String::new();
    if let Some(init) = &init {
        if !init.data.show_captcha_type.is_empty() {
            show_type = init.data.show_captcha_type.clone();
        }
        for setting in &init.data.captcha_settings {
            let value = if setting.settings.is_empty() {
                &setting.settings_key
            } else {
                &setting.settings
            };
            match setting.kind.as_str() {
                "pow" if pow_input.is_empty() && !value.is_empty() => {
                    pow_input = value.clone();
                }
                "slider" if !value.is_empty() => slider_settings = value.clone(),
                _ => {}
            }
        }
    }
    if pow_input.is_empty() {
        return Err(Error::Page);
    }
    if difficulty == 0 {
        difficulty = DEFAULT_DIFFICULTY;
    }
    if difficulty > MAX_DIFFICULTY {
        return Err(Error::Page);
    }
    Ok(Page {
        pow_input,
        difficulty,
        show_type,
        slider_settings,
        debug_info: debug_info(html).unwrap_or_else(random_uuid),
    })
}

/// Balanced JSON object that follows `window.init`.
fn window_init(html: &str) -> Option<String> {
    let anchor = html.find("window.init")? + "window.init".len();
    let rest = &html[anchor..];
    let start = anchor + rest.find('{')?;
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (offset, character) in html[start..].char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                in_string = false;
            }
            continue;
        }
        match character {
            '"' => in_string = true,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(html[start..=start + offset].to_owned());
                }
            }
            _ => {}
        }
    }
    None
}

fn pow_settings(html: &str) -> (String, usize) {
    if let Some(input) = readable_pow_input(html) {
        return (input, readable_difficulty(html).unwrap_or(0));
    }
    obfuscated_pow_settings(html).unwrap_or_default()
}

/// `const powInput = "<token>"` with arbitrary quoting styles.
fn readable_pow_input(html: &str) -> Option<String> {
    let anchor = html.find("powInput")? + "powInput".len();
    let rest = &html[anchor..];
    let mut chars = rest.char_indices().skip_while(|(_, c)| c.is_whitespace());
    let (_, first) = chars.next()?;
    if first != '=' {
        return None;
    }
    let tail = &rest[chars.next().map(|(i, _)| i).unwrap_or(rest.len())..];
    let quote = tail.chars().find(|c| !c.is_whitespace())?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let start = tail.find(quote)? + quote.len_utf8();
    let end = tail[start..].find(quote)? + start;
    let token = &tail[start..end];
    if token.is_empty() || !token.bytes().all(is_token_byte) {
        return None;
    }
    Some(token.to_owned())
}

fn readable_difficulty(html: &str) -> Option<usize> {
    let mut offset = 0usize;
    while let Some(found) = html[offset..].find("difficulty") {
        let at = offset + found + "difficulty".len();
        let tail = &html[at..];
        let digits: String = tail
            .trim_start()
            .trim_start_matches('=')
            .trim_start()
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        if let Ok(value) = digits.parse::<usize>() {
            if value > 0 {
                return Some(value);
            }
        }
        offset = at;
        if offset >= html.len() {
            break;
        }
    }
    None
}

/// `("<token>", <difficulty>, "pow_timeout")` where the argument names are
/// minified away.
fn obfuscated_pow_settings(html: &str) -> Option<(String, usize)> {
    let mut search_from = 0usize;
    let mut found = None;
    while let Some(found_at) = html[search_from..].find(",\"pow") {
        found = Some(search_from + found_at);
        search_from = search_from + found_at + 1;
    }
    let comma = found?;
    let before = &html[..comma];
    let digits_len = before
        .char_indices()
        .rev()
        .take_while(|(_, c)| c.is_ascii_digit())
        .count();
    if digits_len == 0 {
        return None;
    }
    let difficulty: usize = before[before.len() - digits_len..].parse().ok()?;
    let token_end = before.len() - digits_len;
    let between = &before[..token_end];
    let quote = between.strip_suffix(',')?.strip_suffix('"')?;
    let start = quote.rfind('"')? + 1;
    let token = &quote[start..];
    if token.len() < 6 || !token.bytes().all(is_token_byte) {
        return None;
    }
    Some((token.to_owned(), difficulty))
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'_' | b'-' | b'.')
}

/// `something: "<uuid>"` — a page-scoped fingerprint the widget echoes back.
fn debug_info(html: &str) -> Option<String> {
    for (offset, character) in html.char_indices() {
        if character != '"' {
            continue;
        }
        let value = html.get(offset + 1..offset + 37)?;
        if !is_uuid(value) || html.get(offset + 37..offset + 38)? != "\"" {
            continue;
        }
        if html[..offset].trim_end().ends_with(':') {
            return Some(value.to_owned());
        }
    }
    None
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.char_indices().all(|(index, character)| match index {
            8 | 13 | 18 | 23 => character == '-',
            _ => character.is_ascii_hexdigit(),
        })
}

fn random_uuid() -> String {
    let mut bytes = [0u8; 16];
    rand::Rng::fill(&mut rand::thread_rng(), &mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = hex::encode(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_readable_pow_constants() {
        let page =
            parse(r#"<script>const powInput = "qEM5I4OpTkTmPKFL"; const difficulty = 3;</script>"#)
                .unwrap();
        assert_eq!(page.pow_input, "qEM5I4OpTkTmPKFL");
        assert_eq!(page.difficulty, 3);
    }

    #[test]
    fn reads_obfuscated_pow_arguments() {
        let page =
            parse(r#"<script>(function(a,b,c){})("qEM5I4OpTkTmPKFL",2,"pow_timeout");</script>"#)
                .unwrap();
        assert_eq!(page.pow_input, "qEM5I4OpTkTmPKFL");
        assert_eq!(page.difficulty, 2);
    }

    #[test]
    fn reads_window_init_settings_and_balances_nested_braces() {
        let html = r#"<script>window.init = {"data":{"text":"}","show_captcha_type":"slider","captcha_settings":[{"type":"pow","settings_key":"pow-value"},{"type":"slider","settings":"slider-value"}]}};</script>"#;
        let page = parse(html).unwrap();
        assert_eq!(page.pow_input, "pow-value");
        assert_eq!(page.difficulty, 4);
        assert_eq!(page.show_type, "slider");
        assert_eq!(page.slider_settings, "slider-value");
    }

    #[test]
    fn finds_page_debug_uuid_without_echoing_it_as_a_token() {
        let html = r#"<script>{"debugInfo":"0f8fad5b-d9cb-469f-a165-70867728950e"}</script>"#;
        let page = parse(r#"<script>const powInput = "abcdefgh";</script>"#).unwrap();
        assert_ne!(page.debug_info, html);
        assert_eq!(
            debug_info(html).as_deref(),
            Some("0f8fad5b-d9cb-469f-a165-70867728950e")
        );
    }

    #[test]
    fn rejects_pages_without_pow_and_absurd_difficulty() {
        assert_eq!(parse("<html>nothing</html>").unwrap_err(), Error::Page);
        assert_eq!(
            parse(r#"<script>const powInput = "abcdefgh"; const difficulty = 40;</script>"#)
                .unwrap_err(),
            Error::Page
        );
    }

    #[test]
    fn generated_debug_info_is_a_uuid() {
        assert!(is_uuid(&random_uuid()));
    }
}
