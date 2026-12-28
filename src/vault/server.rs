//! The connection to Vaultwarden: whom to trust, and how much an answer may hold.
//!
//! No error from here contains anything the server sent, except for the names in a certificate
//! that does not fit: without them that mistake is hard to find. Errors end up in the log and in the
//! status of a resource, which more people can read than the vault.

use std::time::Duration;

use reqwest::{redirect, Certificate, Client as HttpClient, Response, Url};
use serde::de::DeserializeOwned;
use thiserror::Error;

/// Largest answer to a login, in bytes.
pub const LARGEST_LOGIN: usize = 1 << 20;
/// Largest vault, in bytes. While a new one is read, the last one is still in memory, and
/// both have to fit in the container's memory limit.
pub const LARGEST_VAULT: usize = 48 << 20;
/// Most values in a vault, about 70 for each entry. Small JSON can become large in memory: an
/// empty text has three bytes in an answer and takes 24.
const MOST_VALUES: usize = 1_500_000;

#[derive(Debug, Error)]
pub enum HttpError {
    #[error("Vaultwarden cannot be reached: {0}")]
    Connection(String),
    #[error("Vaultwarden answered with status {0}")]
    Status(u16),
    #[error("Vaultwarden's answer is too large")]
    TooLarge,
    #[error("Vaultwarden's answer has an unexpected form or too many entries")]
    Shape,
}

impl From<reqwest::Error> for HttpError {
    fn from(e: reqwest::Error) -> Self {
        let e = e.without_url();
        let mut text = e.to_string();
        let mut source = std::error::Error::source(&e);
        while let Some(s) = source {
            text.push_str(&format!(": {s}"));
            source = s.source();
        }
        Self::Connection(text)
    }
}

/// The Vaultwarden server, and the client that talks to it.
#[derive(Clone)]
pub struct Server {
    pub http: HttpClient,
    pub base_url: String,
}

impl Server {
    /// With `authority` (PEM), only certificates from it are trusted, and without, those the
    /// system trusts.
    pub fn new(url: &str, allow_http: bool, authority: Option<&[u8]>) -> anyhow::Result<Self> {
        // A password could be part of the address, so no message repeats it.
        let url = url.trim();
        let parsed = Url::parse(url).map_err(|e| anyhow::anyhow!("invalid address: {e}"))?;
        match parsed.scheme() {
            "https" => {}
            "http" if allow_http => {}
            "http" => anyhow::bail!(
                "the address starts with http://, so everyone on the way could read the \
                 login; use https://, or set VAULTWARDEN_ALLOW_HTTP=true"
            ),
            _ => anyhow::bail!("the address must start with https://"),
        }
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            anyhow::bail!("the address may hold no user, password, query or fragment");
        }

        let mut builder = HttpClient::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            // A redirect could send the login to another host.
            .redirect(redirect::Policy::none())
            // The server is asked directly, whatever proxy the environment names.
            .no_proxy();
        if let Some(pem) = authority {
            let certificates = Certificate::from_pem_bundle(pem)
                .map_err(|_| anyhow::anyhow!("the CA file is not valid PEM"))?;
            if certificates.is_empty() {
                anyhow::bail!("the CA file holds no certificate");
            }
            builder = builder.tls_certs_only(certificates);
        }
        Ok(Self {
            http: builder
                .build()
                .map_err(|e| anyhow::anyhow!("cannot set up the connection: {e}"))?,
            base_url: url.trim_end_matches('/').to_string(),
        })
    }
}

/// Read a whole answer of at most `limit` bytes.
pub async fn read_body(mut resp: Response, limit: usize) -> Result<Vec<u8>, HttpError> {
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if body.len() + chunk.len() > limit {
            return Err(HttpError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Read a successful answer of at most `limit` bytes.
pub async fn read_json<T>(resp: Response, limit: usize) -> Result<T, HttpError>
where
    T: DeserializeOwned + Send + 'static,
{
    if !resp.status().is_success() {
        return Err(HttpError::Status(resp.status().as_u16()));
    }
    let body = read_body(resp, limit).await?;
    let values = body.iter().filter(|b| matches!(b, b'{' | b'[' | b','));
    if values.count() > MOST_VALUES {
        return Err(HttpError::TooLarge);
    }
    // The parser's message can quote the answer.
    // Off the async workers, because a large vault takes a while: under a low CPU limit there
    // is only one, and blocking it would delay the leader lease renewal.
    tokio::task::spawn_blocking(move || serde_json::from_slice(&body))
        .await
        .expect("parsing does not panic")
        .map_err(|_| HttpError::Shape)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::net::TcpListener;

    pub fn install_crypto() {
        // main.rs installs it for the real process. Another test may have done so already.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    async fn answer(mut stream: impl AsyncRead + AsyncWrite + Unpin, head: &str, body: &[u8]) {
        let mut request = [0; 4096];
        let _ = stream.read(&mut request).await;
        let head = format!("HTTP/1.1 {head}\r\nconnection: close\r\n\r\n");
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(body).await;
        let _ = stream.shutdown().await;
    }

    /// Asks a server that gives this one answer.
    async fn ask(head: &'static str, body: Vec<u8>, limit: usize) -> Result<Vec<u32>, HttpError> {
        install_crypto();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            answer(stream, head, &body).await;
        });
        let server = Server::new(&url, true, None).unwrap();
        read_json(server.http.get(&server.base_url).send().await?, limit).await
    }

    #[tokio::test]
    async fn an_answer_may_be_as_large_as_the_limit_but_not_larger() {
        // No content-length, so only counting helps.
        assert_eq!(ask("200 OK", b"[1,2]".into(), 5).await.unwrap(), [1, 2]);
        let err = ask("200 OK", b"[1,2]".into(), 4).await.unwrap_err();
        assert!(matches!(err, HttpError::TooLarge), "{err}");
    }

    #[tokio::test]
    async fn an_answer_with_too_many_values_is_not_parsed() {
        let mut body = b"[0".to_vec();
        body.extend(b",0".repeat(MOST_VALUES));
        body.push(b']');
        let err = ask("200 OK", body, LARGEST_VAULT).await.unwrap_err();
        assert!(matches!(err, HttpError::TooLarge), "{err}");
    }

    #[tokio::test]
    async fn no_error_repeats_the_answer() {
        for (head, body) in [
            ("200 OK", "[\"hunter2\"]"),
            ("200 OK", "hunter2"),
            ("500 hunter2", "hunter2"),
            (
                "403 Forbidden\r\nx-info: hunter2",
                "{\"message\":\"hunter2\"}",
            ),
        ] {
            let err = ask(head, body.into(), 100).await.unwrap_err();
            assert!(!format!("{err} {err:?}").contains("hunter2"), "{err:?}");
        }
    }

    #[tokio::test]
    async fn a_proxy_in_the_environment_is_ignored() {
        // Nothing listens there. All other clients in these tests ignore it as well.
        std::env::set_var("http_proxy", "http://127.0.0.1:1");
        let answer = ask("200 OK", b"[1]".into(), 100).await;
        std::env::remove_var("http_proxy");
        assert_eq!(answer.unwrap(), [1]);
    }

    #[tokio::test]
    async fn redirects_are_not_followed() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let head = format!(
            "307 Moved\r\nlocation: http://{}/",
            target.local_addr().unwrap()
        );
        let err = ask(head.leak(), vec![], 100).await.unwrap_err();
        assert!(matches!(err, HttpError::Status(307)), "{err}");
        let asked = tokio::time::timeout(Duration::from_millis(200), target.accept()).await;
        assert!(asked.is_err(), "the other host was asked");
    }

    #[test]
    fn unsuitable_addresses_are_refused_without_repeating_them() {
        install_crypto();
        assert!(Server::new("https://vault.example.com/path/", false, None).is_ok());
        assert!(Server::new("http://vault.example.com", true, None).is_ok());
        for url in [
            "http://vault.example.com/hunter2",
            "https://user:hunter2@vault.example.com",
            "https://hunter2@vault.example.com",
            "https://vault.example.com/?token=hunter2",
            "https://vault.example.com/#hunter2",
            "ftp://vault.example.com/hunter2",
            "hunter2",
            "",
        ] {
            let err = Server::new(url, false, None).err().expect(url).to_string();
            assert!(!err.contains("hunter2"), "{err}");
        }
        for pem in ["", "not a certificate"] {
            let server = Server::new("https://vault.example.com", false, Some(pem.as_bytes()));
            assert!(server.is_err(), "{pem:?}");
        }
    }

    /// A TLS server for `name`, and its certificate as PEM.
    async fn serve_tls(name: &str) -> (u16, String) {
        let made = rcgen::generate_simple_self_signed([name.to_string()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
        #[allow(deprecated)]
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![made.cert.der().clone()], key.into())
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                if let Ok(stream) = acceptor.accept(stream).await {
                    answer(stream, "200 OK", b"[7]").await;
                }
            }
        });
        (port, made.cert.pem())
    }

    #[tokio::test]
    async fn only_a_trusted_certificate_for_the_right_name_is_accepted() {
        install_crypto();
        let get = |port: u16, authority: Option<String>| async move {
            let url = format!("https://127.0.0.1:{port}");
            let server = Server::new(&url, false, authority.as_deref().map(str::as_bytes)).unwrap();
            let resp = server.http.get(&server.base_url).send().await?;
            read_json::<Vec<u32>>(resp, 100).await
        };
        let (port, own) = serve_tls("127.0.0.1").await;
        let (other_port, other) = serve_tls("vault.example.com").await;

        assert_eq!(get(port, Some(own)).await.unwrap(), [7]);
        for (what, port, authority) in [
            ("unknown to the system", port, None),
            ("from another authority", port, Some(other.clone())),
            ("for another name", other_port, Some(other)),
        ] {
            let err = get(port, authority).await.expect_err(what).to_string();
            assert!(err.contains("certificate"), "{what}: {err}");
        }
    }
}
