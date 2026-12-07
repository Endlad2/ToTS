//! Strict parsing of credentials for an operator's own TURN/DTLS relay.
//!
//! This crate never opens sockets, mints credentials, or starts workers.
#![forbid(unsafe_code)]

use serde::Deserialize;
use std::{
    collections::HashSet,
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
};

pub const MAX_CREDENTIALS: usize = 10;
const MAX_URL_BYTES: usize = 512;
const MAX_USERNAME_BYTES: usize = 256;
const MAX_PASSWORD_BYTES: usize = 512;
const MAX_CA_PEM_BYTES: usize = 32 * 1024;
const MAX_CA_CERTIFICATES: usize = 8;
const DEFAULT_DTLS_PORT: u16 = 5349;

#[derive(Clone)]
pub struct Config {
    pub credentials: Vec<Credential>,
    pub ca_pem: Option<String>,
}

#[derive(Clone)]
pub struct Credential {
    pub url: String,
    pub username: String,
    pub password: String,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("credential_count", &self.credentials.len())
            .field("has_private_ca", &self.ca_pem.is_some())
            .finish()
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credential([redacted])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    ConfigShape,
    CredentialCount,
    CredentialShape,
    DtlsUrl,
    Username,
    DuplicateUsername,
    Password,
    CaPem,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ConfigShape => "mine-turns expects only credentials and optional ca_pem",
            Self::CredentialCount => "mine-turns requires 1..=10 credentials",
            Self::CredentialShape => "mine-turns credential requires url, username and password",
            Self::DtlsUrl => "mine-turns requires a valid turns: UDP endpoint",
            Self::Username => "mine-turns requires a valid nonempty TURN username",
            Self::DuplicateUsername => "mine-turns TURN usernames must be distinct",
            Self::Password => "mine-turns requires a valid nonempty TURN password",
            Self::CaPem => "mine-turns ca_pem must be a bounded PEM certificate bundle",
        })
    }
}

impl std::error::Error for Error {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCredential<'a> {
    url: &'a str,
    username: &'a str,
    password: &'a str,
}

impl Config {
    /// Validates a single provider object. Endpoints are returned in canonical
    /// form with an explicit port and `transport=udp`.
    pub fn from_value(value: &serde_json::Value) -> Result<Self, Error> {
        let map = value.as_object().ok_or(Error::ConfigShape)?;
        if map.keys().any(|k| k != "credentials" && k != "ca_pem") {
            return Err(Error::ConfigShape);
        }
        let raw = map
            .get("credentials")
            .and_then(serde_json::Value::as_array)
            .ok_or(Error::ConfigShape)?;
        if !(1..=MAX_CREDENTIALS).contains(&raw.len()) {
            return Err(Error::CredentialCount);
        }
        let ca_pem = map
            .get("ca_pem")
            .map(|value| {
                let pem = value.as_str().ok_or(Error::CaPem)?;
                validate_ca_pem(pem)?;
                Ok(pem.to_owned())
            })
            .transpose()?;
        let mut credentials = Vec::with_capacity(raw.len());
        let mut usernames = HashSet::with_capacity(raw.len());
        for value in raw {
            let item = RawCredential::deserialize(value).map_err(|_| Error::CredentialShape)?;
            if !valid_secret(item.username, MAX_USERNAME_BYTES) || item.username.contains(':') {
                return Err(Error::Username);
            }
            if !usernames.insert(item.username) {
                return Err(Error::DuplicateUsername);
            }
            if !valid_secret(item.password, MAX_PASSWORD_BYTES) {
                return Err(Error::Password);
            }
            credentials.push(Credential {
                url: canonical_dtls_url(item.url)?,
                username: item.username.to_owned(),
                password: item.password.to_owned(),
            });
        }
        Ok(Self {
            credentials,
            ca_pem,
        })
    }
}

fn valid_secret(input: &str, max_len: usize) -> bool {
    !input.is_empty() && input.len() <= max_len && input.bytes().all(|b| b.is_ascii_graphic())
}

fn canonical_dtls_url(input: &str) -> Result<String, Error> {
    if !valid_secret(input, MAX_URL_BYTES) {
        return Err(Error::DtlsUrl);
    }
    let input = input.strip_prefix("turns:").ok_or(Error::DtlsUrl)?;
    let authority = match input.split_once('?') {
        Some((authority, "transport=udp")) => authority,
        Some(_) => return Err(Error::DtlsUrl),
        None => input,
    };
    let (host, port) = if let Some(ipv6) = authority.strip_prefix('[') {
        let (host, suffix) = ipv6.split_once(']').ok_or(Error::DtlsUrl)?;
        let port = if suffix.is_empty() {
            DEFAULT_DTLS_PORT
        } else {
            parse_port(suffix.strip_prefix(':').ok_or(Error::DtlsUrl)?)?
        };
        let addr = host.parse::<Ipv6Addr>().map_err(|_| Error::DtlsUrl)?;
        (format!("[{addr}]"), port)
    } else {
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, parse_port(port)?),
            None => (authority, DEFAULT_DTLS_PORT),
        };
        let normalized = match url::Host::parse(host).map_err(|_| Error::DtlsUrl)? {
            // The WHATWG parser accepts hexadecimal, short-form and octal
            // IPv4. Require the exact same literal accepted by the socket.
            url::Host::Ipv4(addr) if host.parse::<Ipv4Addr>() == Ok(addr) => addr.to_string(),
            url::Host::Domain(domain) if valid_dns(host) && domain.eq_ignore_ascii_case(host) => {
                domain
            }
            _ => return Err(Error::DtlsUrl),
        };
        (normalized, port)
    };
    Ok(format!("turns:{host}:{port}?transport=udp"))
}

fn parse_port(input: &str) -> Result<u16, Error> {
    if input.is_empty() || input.len() > 5 || !input.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::DtlsUrl);
    }
    match input.parse::<u16>() {
        Ok(port) if port != 0 => Ok(port),
        _ => Err(Error::DtlsUrl),
    }
}

fn valid_dns(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn validate_ca_pem(pem: &str) -> Result<(), Error> {
    if pem.is_empty() || pem.len() > MAX_CA_PEM_BYTES || !pem.is_ascii() {
        return Err(Error::CaPem);
    }
    let mut count = 0usize;
    let mut inside = false;
    let mut symbols = 0usize;
    let mut padding = 0usize;
    for line in pem.lines() {
        if !inside {
            match line {
                blank if blank.trim().is_empty() => {}
                "-----BEGIN CERTIFICATE-----" => {
                    inside = true;
                    symbols = 0;
                    padding = 0;
                }
                _ => return Err(Error::CaPem),
            }
        } else if line == "-----END CERTIFICATE-----" {
            if symbols == 0 || (symbols + padding) % 4 != 0 {
                return Err(Error::CaPem);
            }
            inside = false;
            count += 1;
            if count > MAX_CA_CERTIFICATES {
                return Err(Error::CaPem);
            }
        } else {
            for b in line.bytes() {
                match b {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' if padding == 0 => {
                        symbols += 1;
                    }
                    b'=' if padding < 2 => padding += 1,
                    _ => return Err(Error::CaPem),
                }
            }
        }
    }
    if inside || count == 0 {
        return Err(Error::CaPem);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn config(url: &str) -> serde_json::Value {
        json!({"credentials": [{"url":url,"username":"private_user","password":"private_password"}]})
    }

    #[test]
    fn canonicalizes_dns_ip_and_default_port() {
        let cases = [
            ("turns:TURN.Example.Net", "turns:turn.example.net:5349?transport=udp"),
            ("turns:192.0.2.1:5349?transport=udp", "turns:192.0.2.1:5349?transport=udp"),
            ("turns:[2001:0db8::1]:443", "turns:[2001:db8::1]:443?transport=udp"),
            ("turns:localhost", "turns:localhost:5349?transport=udp"),
        ];
        for (input, output) in cases {
            assert_eq!(Config::from_value(&config(input)).unwrap().credentials[0].url, output);
        }
    }

    #[test]
    fn rejects_non_dtls_and_ambiguous_authorities() {
        for input in [
            "turn:example.net", "turns://example.net", "turns:example.net?transport=tcp",
            "turns:example.net?transport=udp&transport=tcp", "turns:user@example.net",
            "turns:example.net/path", "turns:example.net#fragment", "turns:example.net:0",
            "turns:example.net:+1", "turns:example.net:65536", "turns:example.net:",
            "turns:192.0.2", "turns:0xc0000201", "turns:192.000.2.1",
            "turns:2001:db8::1", "turns:[fe80::1%25eth0]", "turns:[2001:db8::1]suffix",
            "turns:example.net.", "turns:exam%70le.net", "turns:bad_label.net", "turns:host\n",
            "turns:", "turns:ñ.example",
        ] {
            assert_eq!(Config::from_value(&config(input)).unwrap_err(), Error::DtlsUrl, "{input:?}");
        }
    }

    #[test]
    fn bounds_credentials_and_rejects_duplicate_usernames() {
        let one = config("turns:one.example")["credentials"][0].clone();
        assert_eq!(Config::from_value(&json!({"credentials": []})).unwrap_err(), Error::CredentialCount);
        assert_eq!(
            Config::from_value(&json!({"credentials": vec![one.clone(); 11]})).unwrap_err(),
            Error::CredentialCount
        );
        let mut duplicate = one.clone();
        duplicate["url"] = json!("turns:second.example");
        assert_eq!(
            Config::from_value(&json!({"credentials": [one, duplicate]})).unwrap_err(),
            Error::DuplicateUsername
        );
    }

    #[test]
    fn rejects_invalid_secret_fields_without_echoing_them() {
        let mut value = config("turns:one.example");
        let cfg = Config::from_value(&value).unwrap();
        let debug = format!("{cfg:?} {:?}", cfg.credentials[0]);
        for secret in ["private_user", "private_password", "one.example"] {
            assert!(!debug.contains(secret));
        }
        value["credentials"][0]["password"] = json!("secret with space");
        let err = Config::from_value(&value).unwrap_err();
        assert_eq!(err, Error::Password);
        assert!(!err.to_string().contains("secret with space"));
        value["credentials"][0]["username"] = json!("foo\nbar");
        assert_eq!(Config::from_value(&value).unwrap_err(), Error::Username);
        value["credentials"][0]["attacker_field"] = json!("secret-metadata");
        assert_eq!(Config::from_value(&value).unwrap_err(), Error::CredentialShape);
    }

    #[test]
    fn accepts_only_certificate_pem_blocks() {
        let cert = "-----BEGIN CERTIFICATE-----\r\nYQ==\r\n-----END CERTIFICATE-----";
        let mut value = config("turns:one.example");
        value["ca_pem"] = json!(format!("{cert}\n\n{cert}\n"));
        assert_eq!(Config::from_value(&value).unwrap().ca_pem.unwrap(), value["ca_pem"]);
        for invalid in [
            String::new(),
            "-----BEGIN PRIVATE KEY-----\nYQ==\n-----END PRIVATE KEY-----".to_owned(),
            "-----BEGIN CERTIFICATE-----\n%%%\n-----END CERTIFICATE-----".to_owned(),
            format!("{cert}\nextra"),
            "A".repeat(MAX_CA_PEM_BYTES + 1),
        ] {
            value["ca_pem"] = json!(invalid);
            assert_eq!(Config::from_value(&value).unwrap_err(), Error::CaPem);
        }
        value["ca_pem"] = serde_json::Value::Null;
        assert_eq!(Config::from_value(&value).unwrap_err(), Error::CaPem);
    }
}
