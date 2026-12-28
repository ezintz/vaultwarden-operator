//! The operator's account, and when to stop offering a password that was refused.

use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;
use tracing::warn;

use super::auth::{authenticate, AuthError};
use super::crypto::VaultKey;
use super::server::{HttpError, Server};

/// Pause after a refused login. It doubles up to the maximum. Vaultwarden limits the logins
/// from one address, and a proxy in front of it may lock the address out.
const MIN_REFUSED_PAUSE: Duration = Duration::from_secs(60);
const MAX_REFUSED_PAUSE: Duration = Duration::from_secs(600);

#[derive(Clone)]
pub struct Login {
    pub email: String,
    pub credentials: CredentialSource,
    /// Vaultwarden sees each ID as a separate device, and sends an email about new ones, so
    /// this must stay the same across restarts.
    pub device_id: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    pub password: String,
    /// Client ID and secret. Used instead of the password to log in; the password is still
    /// needed to decrypt.
    pub api_key: Option<(String, String)>,
}

#[derive(Clone)]
pub enum CredentialSource {
    Fixed(Credentials),
    /// A mounted Secret. It is read again for every login, so that a changed password needs
    /// no restart.
    Directory(PathBuf),
}

impl CredentialSource {
    pub fn load(&self) -> Result<Credentials, AuthError> {
        let directory = match self {
            Self::Fixed(credentials) => return Ok(credentials.clone()),
            // The kubelet replaces the target of this link as a whole. Resolving it once keeps
            // old and new values from being mixed.
            Self::Directory(directory) => {
                std::fs::canonicalize(directory.join("..data")).unwrap_or(directory.clone())
            }
        };
        let read = |name: &str| {
            let text = std::fs::read_to_string(directory.join(name)).map_err(|e| e.kind())?;
            let line = text.strip_suffix('\n').unwrap_or(&text);
            match line.strip_suffix('\r').unwrap_or(line) {
                "" => Err(ErrorKind::UnexpectedEof),
                line => Ok(line.to_string()),
            }
        };
        let optional = |name: &str| match read(name) {
            Ok(text) => Some(text),
            Err(ErrorKind::NotFound) => None,
            Err(e) => {
                warn!(name, err = %e, "cannot read this credential");
                None
            }
        };
        Ok(Credentials {
            password: read("VAULTWARDEN_PASSWORD").map_err(AuthError::NoPassword)?,
            api_key: api_key(
                optional("VAULTWARDEN_CLIENT_ID"),
                optional("VAULTWARDEN_CLIENT_SECRET"),
            ),
        })
    }
}

pub fn api_key(id: Option<String>, secret: Option<String>) -> Option<(String, String)> {
    if id.is_some() != secret.is_some() {
        warn!(
            "only one of VAULTWARDEN_CLIENT_ID and VAULTWARDEN_CLIENT_SECRET is set; both are \
             required for the API key, so the password is used"
        );
    }
    id.zip(secret)
}

/// The login together with what is known about its last refusal.
pub struct Account {
    login: Login,
    refusal: Mutex<Option<Refusal>>,
    limited_at: Mutex<Option<Instant>>,
}

impl Account {
    pub fn new(login: Login) -> Self {
        Self {
            login,
            refusal: Mutex::new(None),
            limited_at: Mutex::new(None),
        }
    }

    /// Log in, unless these credentials were refused a short time ago.
    pub async fn log_in(
        &self,
        server: &Server,
    ) -> Result<(String, String, u64, VaultKey), AuthError> {
        let limited_at = *self.limited_at.lock().unwrap();
        if limited_at.is_some_and(|at| at.elapsed() < MIN_REFUSED_PAUSE) {
            return Err(AuthError::RateLimited);
        }
        let credentials = self.login.credentials.load()?;
        let blocks = |r: &Refusal| r.blocks(&credentials);
        if self.refusal.lock().unwrap().as_ref().is_some_and(blocks) {
            return Err(AuthError::RefusedBefore);
        }
        let result = authenticate(
            &server.http,
            &server.base_url,
            &self.login.email,
            &credentials,
            &self.login.device_id,
        )
        .await;
        // 403 is what a proxy answers that has locked the address out. Vaultwarden itself
        // refuses a login with 400 or 401.
        if let Err(AuthError::Http(HttpError::Status(status @ (403 | 429)))) = result {
            warn!(status, "logins are turned away; waiting a minute");
            *self.limited_at.lock().unwrap() = Some(Instant::now());
            return Err(AuthError::RateLimited);
        }
        let mut refusal = self.refusal.lock().unwrap();
        match &result {
            Err(e) if e.is_refusal() => {
                *refusal = Some(Refusal::after(refusal.take(), credentials));
            }
            Err(_) => {}
            Ok(_) => *refusal = None,
        }
        result
    }
}

/// What was refused last.
struct Refusal {
    credentials: Credentials,
    count: u32,
    at: Instant,
}

impl Refusal {
    fn after(previous: Option<Self>, credentials: Credentials) -> Self {
        let count = match previous {
            Some(p) if p.credentials == credentials => p.count + 1,
            _ => 1,
        };
        Self {
            credentials,
            count,
            at: Instant::now(),
        }
    }

    /// Whether it is too early to offer `credentials`. Others than the refused ones can be
    /// tried at once.
    fn blocks(&self, credentials: &Credentials) -> bool {
        let pause = MIN_REFUSED_PAUSE * 2u32.pow((self.count - 1).min(10));
        self.credentials == *credentials && self.at.elapsed() < pause.min(MAX_REFUSED_PAUSE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn password(password: &str) -> Credentials {
        Credentials {
            password: password.into(),
            api_key: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_pause_grows_and_only_counts_for_the_refused_password() {
        let mut refusal = None;
        for seconds in [60, 120, 240, 480, 600, 600] {
            let now = Refusal::after(refusal, password("old"));
            assert!(!now.blocks(&password("new")));
            tokio::time::advance(Duration::from_secs(seconds - 1)).await;
            assert!(now.blocks(&password("old")), "{seconds}");
            tokio::time::advance(Duration::from_secs(1)).await;
            assert!(!now.blocks(&password("old")), "{seconds}");
            refusal = Some(now);
        }
        assert_eq!(Refusal::after(refusal, password("new")).count, 1);
    }

    #[test]
    fn credentials_are_read_from_a_mounted_secret() {
        let directory = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir(&directory).unwrap();
        let source = CredentialSource::Directory(directory.clone());
        assert!(matches!(source.load(), Err(AuthError::NoPassword(_))));

        let write = |name: &str, text: &str| std::fs::write(directory.join(name), text).unwrap();
        write("VAULTWARDEN_PASSWORD", " a b \r\n");
        assert!(source.load().unwrap() == password(" a b "));
        write("VAULTWARDEN_CLIENT_ID", "user.1");
        assert!(source.load().unwrap() == password(" a b "));
        write("VAULTWARDEN_CLIENT_SECRET", "s\n");
        let api_key = source.load().unwrap().api_key.unwrap();
        assert_eq!(api_key, ("user.1".to_string(), "s".to_string()));

        write("VAULTWARDEN_PASSWORD", "\n");
        assert!(matches!(source.load(), Err(AuthError::NoPassword(_))));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn credentials_come_from_one_revision_of_the_secret() {
        let directory = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir_all(directory.join("..new")).unwrap();
        std::fs::write(directory.join("..new/VAULTWARDEN_PASSWORD"), "new").unwrap();
        std::fs::write(directory.join("VAULTWARDEN_PASSWORD"), "old").unwrap();
        std::os::unix::fs::symlink("..new", directory.join("..data")).unwrap();
        let source = CredentialSource::Directory(directory.clone());
        assert!(source.load().unwrap() == password("new"));
        std::fs::remove_dir_all(directory).unwrap();
    }
}
