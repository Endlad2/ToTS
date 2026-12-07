use crate::{Error, Result};
use ::dtls::{cipher_suite::CipherSuiteId, config::Config, conn::DTLSConn};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, ServerName},
    RootCertStore,
};
use std::{net::SocketAddr, sync::Arc, time::Duration};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const IO_TIMEOUT: Duration = Duration::from_secs(3);

pub(super) struct SecureWire(DTLSConn);

fn endpoint(value: &str) -> Result<(String, u16)> {
    let bad = || Error::Transport("expected turns:<host>[:port]?transport=udp URL".into());
    let body = value.strip_prefix("turns:").ok_or_else(bad)?;
    let (authority, query) = body.split_once('?').unwrap_or((body, "transport=udp"));
    if authority.is_empty()
        || !authority.is_ascii()
        || !authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
        || query != "transport=udp"
    {
        return Err(bad());
    }
    let (host, explicit_port) = if let Some(ipv6) = authority.strip_prefix('[') {
        let (host, suffix) = ipv6.split_once(']').ok_or_else(bad)?;
        host.parse::<std::net::Ipv6Addr>().map_err(|_| bad())?;
        (
            host,
            if suffix.is_empty() {
                None
            } else {
                Some(suffix.strip_prefix(':').ok_or_else(bad)?)
            },
        )
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    ServerName::try_from(host).map_err(|_| bad())?;
    let port = explicit_port
        .map(|port| port.parse::<u16>().map_err(|_| bad()))
        .transpose()?
        .unwrap_or(5349);
    if port == 0 {
        return Err(bad());
    }
    Ok((host.to_owned(), port))
}

fn trusted_roots(ca_pem: Option<&str>) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    if let Some(pem) = ca_pem {
        for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            let cert = cert.map_err(|_| Error::Transport("invalid TURN CA PEM".into()))?;
            roots
                .add(cert)
                .map_err(|_| Error::Transport("invalid TURN CA certificate".into()))?;
        }
        if roots.is_empty() {
            return Err(Error::Transport(
                "TURN CA PEM contains no certificates".into(),
            ));
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    Ok(roots)
}

impl SecureWire {
    pub(super) async fn connect(url: &str, ca_pem: Option<&str>) -> Result<(SocketAddr, Self)> {
        let (host, port) = endpoint(url)?;
        let roots_cas = trusted_roots(ca_pem)?;
        let (server, connection) = tokio::time::timeout(CONNECT_TIMEOUT, async move {
            let server = tokio::net::lookup_host((host.as_str(), port))
                .await?
                .next()
                .ok_or_else(|| Error::Transport("TURN DNS produced no address".into()))?;
            let udp = super::super::socket::connect_udp_pinned(server).await?;
            let config = Config {
                roots_cas,
                server_name: host,
                cipher_suites: vec![
                    CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256,
                    CipherSuiteId::Tls_Ecdhe_Rsa_With_Aes_128_Gcm_Sha256,
                    CipherSuiteId::Tls_Ecdhe_Ecdsa_With_ChaCha20_Poly1305_Sha256,
                    CipherSuiteId::Tls_Ecdhe_Rsa_With_ChaCha20_Poly1305_Sha256,
                ],
                ..Config::default()
            };
            let dtls = DTLSConn::new(Arc::new(udp), config, true, None)
                .await
                .map_err(|error| Error::Transport(format!("TURN/DTLS handshake: {error}")))?;
            Ok::<_, Error>((server, dtls))
        })
        .await
        .map_err(|_| Error::Transport("TURN/DTLS handshake timed out".into()))??;
        Ok((server, Self(connection)))
    }

    pub(super) async fn send(&self, data: &[u8]) -> Result<usize> {
        self.0
            .write(data, Some(IO_TIMEOUT))
            .await
            .map_err(|error| Error::Transport(format!("TURN/DTLS send: {error}")))
    }

    pub(super) async fn recv(&self, data: &mut [u8]) -> Result<usize> {
        self.0
            .read(data, None)
            .await
            .map_err(|error| Error::Transport(format!("TURN/DTLS receive: {error}")))
    }

    pub(super) async fn close(&self) {
        let _ = tokio::time::timeout(IO_TIMEOUT, self.0.close()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restricts_transport_and_preserves_tls_identity() {
        assert_eq!(
            endpoint("turns:example.net:5349?transport=udp").unwrap(),
            ("example.net".into(), 5349)
        );
        assert_eq!(
            endpoint("turns:127.0.0.1:443?transport=udp").unwrap(),
            ("127.0.0.1".into(), 443)
        );
        assert_eq!(endpoint("turns:[::1]").unwrap(), ("::1".into(), 5349));
        for value in [
            "turn:example.net",
            "turns:example.net?transport=tcp",
            "turns:example.net?transport=udp&transport=tcp",
            "turns:example.net:",
            "turns:user@example.net",
            "turns:example.net/path",
            "turns:example.net:0",
        ] {
            assert!(endpoint(value).is_err(), "{value}");
        }
    }

    #[test]
    fn invalid_explicit_trust_does_not_fall_back_to_public_roots() {
        assert!(trusted_roots(None).is_ok());
        assert!(trusted_roots(Some("not a certificate")).is_err());
    }
}
