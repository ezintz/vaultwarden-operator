//! Vaultwarden client: authentication, cached vault sync, and secret lookup.
//!
//! `VaultClient` is the central shared state. It holds the authenticated session
//! (tokens, symmetric key) and a cache of the vault, whose entries stay encrypted. It exposes
//! `fetch_secrets` to the controller and runs background tasks for:
//! - `start_token_refresh` — proactively refreshes the access token before expiry.
//! - `start_vault_cache_refresh` — periodically re-syncs the whole vault.

pub mod auth;
pub mod collections;
pub mod cose;
pub mod crypto;
mod login;
mod server;
pub mod sync;

use std::{sync::Arc, time::Duration};

use thiserror::Error;
use tokio::sync::RwLock;
use tokio::time::{self, Instant};
use tracing::{debug, info, warn};

use crate::metrics::Metrics;
use auth::{refresh_token, AuthError};
use collections::Snapshot;
use crypto::VaultKey;
use login::Account;
pub use login::{api_key, CredentialSource, Credentials, Login};
pub use server::Server;
pub use sync::SecretSource;
use sync::{fetch_sync, LookupError, SyncError, SyncResponse};

/// Shortest pause between background token refreshes.
const MIN_TOKEN_REFRESH_INTERVAL: Duration = Duration::from_secs(10);

/// Pause after a failed background token refresh. It doubles up to the maximum, so that a
/// revoked password doesn't look like an attack to Vaultwarden or a proxy in front of it.
const MIN_AUTH_BACKOFF: Duration = Duration::from_secs(30);
const MAX_AUTH_BACKOFF: Duration = Duration::from_secs(300);

/// Least time between two refreshes when resources force them.
const FORCED_PAUSE: Duration = Duration::from_secs(5);

/// How often the credentials are read again while the first login is refused.
const REFUSED_CHECK_INTERVAL: Duration =
    Duration::from_millis(if cfg!(test) { 100 } else { 10_000 });

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("auth error: {0}")]
    Auth(#[from] AuthError),
    #[error("sync error: {0}")]
    Sync(#[from] SyncError),
    #[error("{0}")]
    Lookup(#[from] LookupError),
    #[error("the operator's account is not a member of the configured organization")]
    NotAMember,
    #[error(
        "the last copy of the vault is too old, because Vaultwarden can't be reached or refuses \
         the operator; see the operator's log"
    )]
    Stale,
}

impl VaultError {
    fn may_pass_with_a_refresh(&self) -> bool {
        match self {
            Self::Lookup(e) => e.is_stale_miss(),
            other => other.is_unavailable(),
        }
    }

    /// Whether the vault as a whole can't be read now, whatever was asked for.
    pub fn is_unavailable(&self) -> bool {
        matches!(self, Self::NotAMember | Self::Stale)
    }
}

/// How the cached vault is kept up to date.
#[derive(Debug, Clone, Copy)]
pub struct CachePolicy {
    /// Minimum time between on-demand refreshes. The background refresh and forced
    /// refreshes don't wait for it.
    pub min_refresh_interval: Duration,
    /// Nothing is read from a copy older than this.
    pub max_age: Duration,
}

#[derive(Debug, Clone)]
pub struct SecretRequest {
    pub name: String,
    /// Which value of the item to read.
    pub source: SecretSource,
}

/// Shared session state protected by a readers-writer lock.
struct Session {
    access_token: String,
    refresh_token: String,
    /// Absolute instant when the access token expires.
    token_expires_at: Instant,
    sym_key: VaultKey,
    /// The account's encrypted user key as of the first sync after logging in. When a later
    /// sync returns a different one, `sym_key` is outdated.
    profile_key: Option<String>,
    /// `None` before the first sync, and while the account is not a member of the organization.
    vault: Option<CachedVault>,
    /// When the vault cache was last successfully refreshed (by either the
    /// background timer or an on-demand refresh-on-miss).
    last_refresh_at: Instant,
    /// When a refresh last ended, whether or not it succeeded.
    last_attempt_at: Instant,
}

struct CachedVault {
    /// When the sync was requested. Anything changed later may be missing.
    requested_at: Instant,
    vault: Arc<Snapshot>,
}

/// The shared Vaultwarden client.
///
/// Clone cheaply — the inner state is `Arc`-wrapped.
#[derive(Clone)]
pub struct VaultClient {
    inner: Arc<RwLock<Session>>,
    server: Server,
    /// Id of the only organization that is read.
    organization: String,
    account: Arc<Account>,
    /// Serializes on-demand refreshes triggered by cache misses, so a batch of
    /// reconciles failing at once collapses into a single re-sync.
    refresh_lock: Arc<tokio::sync::Mutex<()>>,
    /// Serializes renewing the session. Never held while waiting for `refresh_lock`.
    token_lock: Arc<tokio::sync::Mutex<()>>,
    /// Lets one reconcile decrypt at a time: a large entry takes many times its size in memory,
    /// and a refresh or a login may run beside it.
    readers: Arc<tokio::sync::Semaphore>,
    cache: CachePolicy,
    metrics: Arc<Metrics>,
}

impl VaultClient {
    /// Create and authenticate a new `VaultClient`.
    ///
    /// Runs the full auth flow immediately; returns an error if auth fails.
    pub async fn new(
        server: Server,
        organization: String,
        account: Arc<Account>,
        cache: CachePolicy,
        metrics: Arc<Metrics>,
    ) -> Result<Self, VaultError> {
        let (access_token, refresh_tok, expires_in, sym_key) = account.log_in(&server).await?;
        let token_expires_at = Instant::now() + lifetime(expires_in);

        let client = Self {
            inner: Arc::new(RwLock::new(Session {
                access_token,
                refresh_token: refresh_tok,
                token_expires_at,
                sym_key,
                profile_key: None,
                vault: None,
                last_refresh_at: Instant::now(),
                last_attempt_at: Instant::now(),
            })),
            server,
            organization,
            account,
            refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            token_lock: Arc::new(tokio::sync::Mutex::new(())),
            readers: Arc::new(tokio::sync::Semaphore::new(1)),
            cache,
            metrics,
        };

        // Perform the initial vault sync so reconciles can start immediately.
        client.refresh_vault_cache().await?;

        Ok(client)
    }

    /// Return the decrypted values for all requested lookups, index-aligned
    /// with `requests`.
    ///
    /// All-or-nothing: if any lookup fails, the entire call fails (no partial writes).
    ///
    /// On a staleness-class miss (see `LookupError::is_stale_miss`), this triggers one
    /// on-demand vault re-sync — subject to `min_refresh_interval` cooldown so a batch
    /// of CRs failing at once collapses into a single `/api/sync` call — and retries
    /// the lookups once against the refreshed cache. This is what lets a just-recreated
    /// Vaultwarden item become visible in seconds instead of waiting for the next
    /// background refresh (up to `VAULT_CACHE_REFRESH_INTERVAL`).
    pub async fn fetch_secrets(
        &self,
        namespace: &str,
        requests: &[SecretRequest],
    ) -> Result<Vec<String>, VaultError> {
        let requested_at = Instant::now();
        match self.try_fetch_secrets(namespace, requests).await {
            Err(e) if e.may_pass_with_a_refresh() => {
                debug!(err = %e, "cache miss; attempting on-demand refresh");
                self.refresh_if_due(requested_at).await;
                // Also after a failed refresh, which may have found out that the account
                // was removed from the organization.
                self.try_fetch_secrets(namespace, requests).await
            }
            other => other,
        }
    }

    async fn try_fetch_secrets(
        &self,
        namespace: &str,
        requests: &[SecretRequest],
    ) -> Result<Vec<String>, VaultError> {
        // Taken before the copy, which could become too old while waiting.
        let permit = self.readers.clone().acquire_owned().await;
        let permit = permit.expect("is never closed");
        let vault = self.usable_copy().await?;
        // Off the async workers, because decrypting a large collection takes a while, and not
        // many at once, because it takes memory.
        let (namespace, requests) = (namespace.to_string(), requests.to_vec());
        let values = tokio::task::spawn_blocking(move || {
            // Goes on when the reconcile is cancelled, so the permit has to stay with it.
            let _permit = permit;
            vault.read(&namespace, &requests)
        });
        let values = values.await.expect("reading an entry does not panic")?;
        // The account may have been removed in the meantime, or the copy become too old.
        self.usable_copy().await?;
        Ok(values)
    }

    /// When the copy of the vault was requested from the server.
    pub async fn copy_requested_at(&self) -> Option<Instant> {
        self.inner
            .read()
            .await
            .vault
            .as_ref()
            .map(|copy| copy.requested_at)
    }

    async fn usable_copy(&self) -> Result<Arc<Snapshot>, VaultError> {
        let session = self.inner.read().await;
        let copy = session.vault.as_ref().ok_or(VaultError::NotAMember)?;
        if copy.requested_at.elapsed() > self.cache.max_age {
            return Err(VaultError::Stale);
        }
        Ok(copy.vault.clone())
    }

    /// Refresh the vault cache on demand if the cooldown since the last refresh
    /// (background or on-demand) has elapsed. Returns whether the cache was refreshed since
    /// `requested_at`, be it by this call or by one it waited for.
    ///
    /// The cooldown check is repeated under `refresh_lock` so concurrent callers
    /// collapse into at most one sync per cooldown window instead of each racing
    /// past a stale check.
    async fn refresh_if_due(&self, requested_at: Instant) -> bool {
        let _guard = self.refresh_lock.lock().await;

        let (last_refresh_at, last_attempt_at) = {
            let session = self.inner.read().await;
            (session.last_refresh_at, session.last_attempt_at)
        };
        if last_refresh_at >= requested_at {
            return true;
        }
        // Failed attempts count, or everything that waits for an unreachable server would
        // keep asking it.
        let since_last = last_attempt_at.elapsed();
        if since_last < self.cache.min_refresh_interval {
            debug!(?since_last, "on-demand refresh skipped; within cooldown");
            return false;
        }

        match self.refresh_vault_cache().await {
            Ok(()) => true,
            Err(e) => {
                warn!(err = %e, "on-demand vault refresh failed");
                false
            }
        }
    }

    /// Force a vault re-sync for an explicit user request (the force-sync annotation),
    /// bypassing the `min_refresh_interval` cooldown.
    ///
    /// `requested_at` is when the caller's request began. If another refresh already
    /// asked the server after that point (e.g. `kubectl annotate --all` fanning out across
    /// many CRs), the cache is already fresh enough and this is a no-op — so a batch
    /// collapses into a single `/api/sync` call. One that only completed after that point
    /// may have read the value from before a change.
    pub async fn force_refresh(&self, requested_at: Instant) -> Result<(), VaultError> {
        let _guard = self.refresh_lock.lock().await;

        let read_at = {
            let session = self.inner.read().await;
            let copy = session.vault.as_ref();
            copy.map_or(session.last_refresh_at, |copy| copy.requested_at)
        };
        if read_at >= requested_at {
            debug!("forced refresh skipped; cache already refreshed since the request");
            return Ok(());
        }

        // Anyone who may annotate a resource can ask for this, again and again.
        let since_last = self.inner.read().await.last_attempt_at.elapsed();
        time::sleep(FORCED_PAUSE.saturating_sub(since_last)).await;
        self.refresh_vault_cache().await
    }

    /// Re-sync the entire vault and replace the cache, whose entries stay encrypted.
    pub async fn refresh_vault_cache(&self) -> Result<(), VaultError> {
        let result = self.try_refresh_vault_cache().await;
        self.inner.write().await.last_attempt_at = Instant::now();
        match &result {
            Ok(()) => self.metrics.vault_refresh_succeeded(),
            Err(_) => self.metrics.vault_refresh_failed(),
        }
        result
    }

    async fn try_refresh_vault_cache(&self) -> Result<(), VaultError> {
        self.ensure_valid_token().await?;

        let mut requested_at = Instant::now();
        let mut sync_resp = self.sync_as_member().await?;
        if self.user_key_changed(&sync_resp).await {
            info!("the account's encryption key changed; logging in again");
            // The key derivation needs memory of its own.
            drop(sync_resp);
            {
                let _guard = self.token_lock.lock().await;
                self.re_authenticate().await?;
            }
            requested_at = Instant::now();
            sync_resp = self.sync_as_member().await?;
        }

        let sym_key = self.inner.read().await.sym_key.clone();
        let profile_key = sync_resp.profile.key.clone();
        let organization = self.organization.clone();
        // Off the async workers, as in `read_json`.
        let vault =
            tokio::task::spawn_blocking(move || Snapshot::new(sync_resp, &sym_key, &organization));
        let vault = match vault.await.expect("reading the vault does not panic") {
            Ok(vault) => vault,
            Err(e) => {
                // The key may have changed between the login and the sync. No account has an
                // empty key, so the next refresh logs in again.
                self.inner.write().await.profile_key = Some(String::new());
                return Err(e.into());
            }
        };
        let new_count = vault.count();

        let mut session = self.inner.write().await;
        let old_count = session.vault.as_ref().map(|c| c.vault.count());
        if old_count != Some(new_count) {
            info!(
                ?old_count,
                new_count, "number of entries in the organization changed"
            );
        }
        session.profile_key = Some(profile_key);
        session.vault = Some(CachedVault {
            requested_at,
            vault: Arc::new(vault),
        });
        session.last_refresh_at = Instant::now();
        debug!(count = new_count, "vault cache refreshed");
        Ok(())
    }

    /// Whether the user key was replaced since we logged in.
    async fn user_key_changed(&self, sync: &SyncResponse) -> bool {
        let session = self.inner.read().await;
        session
            .profile_key
            .as_ref()
            .is_some_and(|key| *key != sync.profile.key)
    }

    /// Fetch the vault, and drop the cached one if the account is no longer in the
    /// organization. That is not an outage but a decision, so it applies at once.
    async fn sync_as_member(&self) -> Result<SyncResponse, VaultError> {
        let sync = self.sync_or_reauth().await?;
        if !sync.is_member_of(&self.organization) {
            self.inner.write().await.vault = None;
            return Err(VaultError::NotAMember);
        }
        Ok(sync)
    }

    /// Fetch the vault, renewing the session once if the server rejects the token.
    async fn sync_or_reauth(&self) -> Result<SyncResponse, VaultError> {
        let access_token = self.inner.read().await.access_token.clone();
        match fetch_sync(&self.server.http, &self.server.base_url, &access_token).await {
            Err(SyncError::Unauthorized) => {
                warn!("401 during sync; refreshing token");
                self.renew_rejected_token(&access_token).await?;
                let access_token = self.inner.read().await.access_token.clone();
                Ok(fetch_sync(&self.server.http, &self.server.base_url, &access_token).await?)
            }
            other => Ok(other?),
        }
    }

    /// Spawn a background task that keeps the access token fresh.
    ///
    /// Wakes up ~60 seconds before the token expires and refreshes it.
    /// On failure, backs off 30 s and up to 5 minutes, then retries. Runs until `ctx` is
    /// cancelled.
    pub async fn start_token_refresh(self, mut ctx: tokio::sync::watch::Receiver<bool>) {
        let mut backoff = MIN_AUTH_BACKOFF;
        loop {
            let sleep_dur = {
                let session = self.inner.read().await;
                let refresh_at = session
                    .token_expires_at
                    .checked_sub(Duration::from_secs(60))
                    .unwrap_or_else(Instant::now);
                // With a very short token lifetime this would be 0 every time.
                refresh_at
                    .saturating_duration_since(Instant::now())
                    .max(MIN_TOKEN_REFRESH_INTERVAL)
            };
            debug!(sleep_secs = sleep_dur.as_secs(), "token refresh sleeping");

            tokio::select! {
                _ = time::sleep(sleep_dur) => {}
                _ = ctx.changed() => {
                    info!("background token refresh stopped");
                    return;
                }
            }

            let renewed = {
                // A login derives a key, which needs memory that a vault being read may take.
                let _guard = self.refresh_lock.lock().await;
                self.ensure_valid_token().await
            };
            if let Err(e) = renewed {
                warn!(err = %e, ?backoff, "background token refresh failed; backing off");
                tokio::select! {
                    _ = time::sleep(backoff) => {}
                    _ = ctx.changed() => { return; }
                }
                backoff = (backoff * 2).min(MAX_AUTH_BACKOFF);
            } else {
                backoff = MIN_AUTH_BACKOFF;
                debug!("background token refresh succeeded");
            }
        }
    }

    /// Spawn a background task that re-syncs the vault on `interval`.
    pub async fn start_vault_cache_refresh(
        self,
        interval: Duration,
        mut ctx: tokio::sync::watch::Receiver<bool>,
    ) {
        let mut ticker = time::interval(interval);
        // After a slow failure, wait again instead of catching up on missed ticks.
        ticker.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        ticker.tick().await; // consume the immediate first tick

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let _guard = self.refresh_lock.lock().await;
                    if let Err(e) = self.refresh_vault_cache().await {
                        warn!(err = %e, "background vault sync failed");
                    } else {
                        debug!("background vault sync completed");
                    }
                }
                _ = ctx.changed() => {
                    info!("background vault cache refresh stopped");
                    return;
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Token management internals
    // -----------------------------------------------------------------------

    async fn ensure_valid_token(&self) -> Result<(), VaultError> {
        // Whoever comes second finds the new token instead of logging in as well.
        let _guard = self.token_lock.lock().await;
        let expires_at = self.inner.read().await.token_expires_at;
        if Instant::now() + Duration::from_secs(60) >= expires_at {
            debug!("token expiring soon; refreshing");
            self.do_refresh_or_reauth().await?;
        }
        Ok(())
    }

    /// Renew the token after the server rejected `rejected`, unless that happened already.
    async fn renew_rejected_token(&self, rejected: &str) -> Result<(), VaultError> {
        let _guard = self.token_lock.lock().await;
        if self.inner.read().await.access_token != rejected {
            return Ok(());
        }
        self.do_refresh_or_reauth().await
    }

    /// The caller must hold `token_lock`.
    async fn do_refresh_or_reauth(&self) -> Result<(), VaultError> {
        let current_rt = self.inner.read().await.refresh_token.clone();

        match refresh_token(&self.server.http, &self.server.base_url, &current_rt).await {
            Ok((new_at, new_rt, expires_in)) => {
                let mut session = self.inner.write().await;
                session.access_token = new_at;
                if let Some(rt) = new_rt {
                    session.refresh_token = rt;
                }
                session.token_expires_at = Instant::now() + lifetime(expires_in);
                debug!("token refreshed via refresh_token grant");
                Ok(())
            }
            Err(e) => {
                warn!(err = %e, "token refresh failed; attempting full re-auth");
                self.re_authenticate().await
            }
        }
    }

    /// The caller must hold `token_lock`.
    async fn re_authenticate(&self) -> Result<(), VaultError> {
        let (access_token, refresh_tok, expires_in, sym_key) =
            self.account.log_in(&self.server).await?;

        let mut session = self.inner.write().await;
        session.access_token = access_token;
        session.refresh_token = refresh_tok;
        session.token_expires_at = Instant::now() + lifetime(expires_in);
        session.sym_key = sym_key;
        session.profile_key = None;
        info!("re-authentication successful");
        Ok(())
    }
}

/// How long a token is used. The server could name a time that no clock can hold.
fn lifetime(expires_in: u64) -> Duration {
    Duration::from_secs(expires_in.min(24 * 3600))
}

/// Log in and read the vault for the first time. Gives up after three errors, but waits as long
/// as it takes after a refused login: exiting would only offer the same password again at the
/// next start.
pub async fn initialize_vault_client(
    server: Server,
    organization: &str,
    login: Login,
    cache: CachePolicy,
    metrics: Arc<Metrics>,
) -> Result<VaultClient, VaultError> {
    info!("initializing Vaultwarden client...");
    let max_retries = 3u64;
    let account = Arc::new(Account::new(login));

    let mut attempt = 1;
    loop {
        let result = VaultClient::new(
            server.clone(),
            organization.to_string(),
            account.clone(),
            cache,
            metrics.clone(),
        )
        .await;
        let backoff = match result {
            Ok(client) => {
                info!("Vaultwarden client initialized successfully");
                return Ok(client);
            }
            Err(VaultError::Auth(AuthError::RefusedBefore | AuthError::RateLimited)) => {
                REFUSED_CHECK_INTERVAL
            }
            Err(VaultError::Auth(e)) if e.is_refusal() => {
                warn!(err = %e, "login refused; waiting for other credentials, or to try again");
                REFUSED_CHECK_INTERVAL
            }
            Err(e) => {
                warn!(attempt, err = %e, "vault client init attempt failed");
                if attempt == max_retries {
                    return Err(e);
                }
                attempt += 1;
                Duration::from_secs(attempt * attempt * 5)
            }
        };
        time::sleep(backoff).await;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::collections::tests::{collection, entry, sync_as, ORG};
    use super::cose::testing;
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A Vaultwarden with one item, whose account can be upgraded to V2 encryption.
    #[derive(Default)]
    pub(crate) struct FakeServer {
        upgraded: AtomicBool,
        logins: AtomicUsize,
        syncs: AtomicUsize,
        /// Answers every request with status 500.
        pub(crate) down: AtomicBool,
        no_login: AtomicBool,
        /// Answers every login and token renewal with status 400, as after a changed password.
        refuses: AtomicBool,
        /// Answers every login and token renewal with this status, unless it is 0.
        turns_away: AtomicUsize,
        /// Lifetime of a token; 0 for the usual two hours.
        expires_in: std::sync::atomic::AtomicU64,
        /// The account is no longer in the organization.
        removed: AtomicBool,
        devices: std::sync::Mutex<std::collections::BTreeSet<String>>,
    }

    impl FakeServer {
        fn respond(&self, path: &str) -> serde_json::Value {
            let (alg, content_type) = if self.upgraded.load(Ordering::SeqCst) {
                (testing::XAES, "new")
            } else {
                (testing::CBC_HMAC, "old")
            };
            let master_key = crypto::make_master_key(
                "pw",
                "u@example.com",
                crypto::KDF_PBKDF2,
                5000,
                None,
                None,
            )
            .unwrap();
            let wrapped_key = testing::cipher_string(&testing::encrypt(
                testing::header(testing::CBC_HMAC, 0, testing::LEGACY_KEY),
                &crypto::stretch_key(&master_key).unwrap().into(),
                &testing::pad(&testing::key_bytes(alg, 1), 120),
            ));
            match path {
                "/identity/accounts/prelogin" => {
                    serde_json::json!({"kdf": 0, "kdfIterations": 5000})
                }
                "/identity/connect/token" => {
                    let expires_in = match self.expires_in.load(Ordering::SeqCst) {
                        0 => 7200,
                        other => other,
                    };
                    self.logins.fetch_add(1, Ordering::SeqCst);
                    serde_json::json!({"access_token": "t", "refresh_token": "r",
                                       "expires_in": expires_in, "Key": wrapped_key})
                }
                "/api/sync" => {
                    let mut sync = sync_as(
                        alg,
                        vec![collection("c", "my-app")],
                        vec![entry("item", content_type, &["c"])],
                    );
                    sync["profile"]["key"] = wrapped_key.into();
                    self.syncs.fetch_add(1, Ordering::SeqCst);
                    if self.removed.load(Ordering::SeqCst) {
                        sync["profile"]["organizations"] = serde_json::json!([]);
                    }
                    sync
                }
                other => panic!("unexpected request: {other}"),
            }
        }

        async fn serve(self: Arc<Self>) -> String {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    // Requests are small, but the headers and body can arrive separately.
                    let mut request = Vec::new();
                    loop {
                        stream.read_buf(&mut request).await.unwrap();
                        let text = String::from_utf8_lossy(&request).to_lowercase();
                        let Some((head, body)) = text.split_once("\r\n\r\n") else {
                            continue;
                        };
                        let length = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length: "))
                            .map_or(0, |l| l.trim().parse().unwrap());
                        if body.len() >= length {
                            break;
                        }
                    }
                    let request = String::from_utf8_lossy(&request);
                    let path = request.split(' ').nth(1).unwrap();
                    if let Some((_, rest)) = request.split_once("deviceIdentifier=") {
                        let device = rest.split('&').next().unwrap().to_string();
                        self.devices.lock().unwrap().insert(device);
                    }
                    let body = self.respond(path).to_string();
                    let status = match self.down.load(Ordering::SeqCst)
                        || path.starts_with("/identity") && self.no_login.load(Ordering::SeqCst)
                    {
                        true => "500 Down",
                        false
                            if path == "/identity/connect/token"
                                && self.turns_away.load(Ordering::SeqCst) == 403 =>
                        {
                            "403 Forbidden"
                        }
                        false
                            if path == "/identity/connect/token"
                                && self.turns_away.load(Ordering::SeqCst) == 429 =>
                        {
                            "429 Too Many Requests"
                        }
                        false
                            if path == "/identity/connect/token"
                                && self.refuses.load(Ordering::SeqCst) =>
                        {
                            "400 Refused"
                        }
                        false => "200 OK",
                    };
                    let response = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(response.as_bytes()).await.unwrap();
                }
            });
            url
        }
    }

    pub(crate) async fn connect(
        server: &Arc<FakeServer>,
        min_refresh_interval: Duration,
    ) -> VaultClient {
        let credentials = CredentialSource::Fixed(Credentials {
            password: "pw".into(),
            api_key: None,
        });
        connect_with(server, min_refresh_interval, credentials).await
    }

    fn login(credentials: CredentialSource) -> Login {
        Login {
            email: "u@example.com".into(),
            credentials,
            device_id: "device".into(),
        }
    }

    async fn connect_with(
        server: &Arc<FakeServer>,
        min_refresh_interval: Duration,
        credentials: CredentialSource,
    ) -> VaultClient {
        server::tests::install_crypto();
        VaultClient::new(
            Server::new(&server.clone().serve().await, true, None).unwrap(),
            ORG.into(),
            Arc::new(Account::new(login(credentials))),
            CachePolicy {
                min_refresh_interval,
                max_age: Duration::from_secs(3600),
            },
            Arc::new(Metrics::default()),
        )
        .await
        .unwrap()
    }

    /// A lookup that missed while another refresh was running must use its result.
    #[tokio::test]
    async fn a_refresh_since_the_request_counts_despite_the_cooldown() {
        let client = connect(&Arc::default(), Duration::from_secs(3600)).await;
        let missed_at = Instant::now();
        client.refresh_vault_cache().await.unwrap();
        assert!(client.refresh_if_due(missed_at).await);
        assert!(!client.refresh_if_due(Instant::now()).await);
    }

    #[tokio::test]
    async fn a_token_is_renewed_only_if_it_is_still_the_rejected_one() {
        let server = Arc::new(FakeServer::default());
        let client = connect(&server, Duration::ZERO).await;
        let logins = || server.logins.load(Ordering::SeqCst);
        assert_eq!(logins(), 1);
        client.renew_rejected_token("older").await.unwrap();
        assert_eq!(logins(), 1);
        client.renew_rejected_token("t").await.unwrap();
        assert_eq!(logins(), 2);
    }

    /// Vaultwarden sends an email for each new device.
    #[tokio::test]
    async fn all_logins_use_the_given_device_id() {
        let server = Arc::new(FakeServer::default());
        let client = connect(&server, Duration::ZERO).await;
        client.renew_rejected_token("t").await.unwrap();
        connect(&server, Duration::ZERO).await;
        assert_eq!(server.logins.load(Ordering::SeqCst), 3);
        assert_eq!(
            *server.devices.lock().unwrap(),
            ["device".to_string()].into()
        );
    }

    /// Upgrading an account to V2 encryption keeps its sessions, so the operator has to
    /// notice the new user key by itself.
    #[tokio::test]
    async fn logs_in_again_when_the_user_key_changes() {
        let server = Arc::new(FakeServer::default());
        let client = connect(&server, Duration::ZERO).await;
        let request = [SecretRequest {
            name: "item".into(),
            source: SecretSource::Default,
        }];
        assert_eq!(
            client.fetch_secrets("my-app", &request).await.unwrap(),
            ["old"]
        );

        client.refresh_vault_cache().await.unwrap();
        assert_eq!(server.logins.load(Ordering::SeqCst), 1);

        server.upgraded.store(true, Ordering::SeqCst);
        client.refresh_vault_cache().await.unwrap();
        assert_eq!(
            client.fetch_secrets("my-app", &request).await.unwrap(),
            ["new"]
        );
        assert_eq!(server.logins.load(Ordering::SeqCst), 2);

        client.refresh_vault_cache().await.unwrap();
        assert_eq!(server.logins.load(Ordering::SeqCst), 2);
    }

    async fn read(client: &VaultClient) -> Result<String, VaultError> {
        let request = SecretRequest {
            name: "item".into(),
            source: SecretSource::Default,
        };
        let values = client.fetch_secrets("my-app", &[request]).await?;
        Ok(values.into_iter().next().unwrap())
    }

    #[tokio::test]
    async fn a_short_outage_does_not_matter_and_a_long_one_stops_reads() {
        let server = Arc::new(FakeServer::default());
        let mut client = connect(&server, Duration::ZERO).await;
        server.down.store(true, Ordering::SeqCst);
        assert!(client.refresh_vault_cache().await.is_err());
        assert_eq!(read(&client).await.unwrap(), "old");

        client.cache.max_age = Duration::ZERO;
        let err = read(&client).await.unwrap_err();
        assert!(matches!(err, VaultError::Stale), "{err}");
    }

    #[tokio::test]
    async fn an_old_copy_is_renewed_when_the_server_is_back() {
        let server = Arc::new(FakeServer::default());
        let mut client = connect(&server, Duration::ZERO).await;
        client.cache.max_age = Duration::from_secs(2);
        time::sleep(Duration::from_millis(2100)).await;
        let syncs = server.syncs.load(Ordering::SeqCst);
        assert_eq!(read(&client).await.unwrap(), "old");
        assert_eq!(server.syncs.load(Ordering::SeqCst), syncs + 1);
    }

    #[tokio::test]
    async fn an_account_removed_from_the_organization_reads_nothing_at_once() {
        let server = Arc::new(FakeServer::default());
        let client = connect(&server, Duration::ZERO).await;
        assert_eq!(read(&client).await.unwrap(), "old");

        server.removed.store(true, Ordering::SeqCst);
        assert!(client.refresh_vault_cache().await.is_err());
        // An outage afterwards must not bring the last copy back.
        server.down.store(true, Ordering::SeqCst);
        let err = read(&client).await.unwrap_err();
        assert!(matches!(err, VaultError::NotAMember), "{err}");

        server.down.store(false, Ordering::SeqCst);
        server.removed.store(false, Ordering::SeqCst);
        assert_eq!(read(&client).await.unwrap(), "old");
    }

    /// Removed and invited again, but not confirmed yet.
    #[test]
    fn a_membership_without_a_key_is_none() {
        let sync = |organization: serde_json::Value| -> SyncResponse {
            let profile = serde_json::json!({"id": "", "email": "", "key": "", "organizations": [organization]});
            serde_json::from_value(serde_json::json!({ "profile": profile })).unwrap()
        };
        assert!(sync(serde_json::json!({"id": ORG, "key": "k"})).is_member_of(ORG));
        assert!(!sync(serde_json::json!({"id": ORG, "key": null})).is_member_of(ORG));
        assert!(!sync(serde_json::json!({"id": ORG})).is_member_of(ORG));
    }

    #[tokio::test]
    async fn a_removal_counts_for_a_read_that_is_already_running() {
        let client = connect(&Arc::default(), Duration::ZERO).await;
        let request = [SecretRequest {
            name: "item".into(),
            source: SecretSource::Default,
        }];
        // `join!` starts the read first. It then waits for another thread.
        let (values, ()) = tokio::join!(client.try_fetch_secrets("my-app", &request), async {
            client.inner.write().await.vault = None;
        });
        assert!(matches!(values, Err(VaultError::NotAMember)));
    }

    #[tokio::test]
    async fn forced_refreshes_keep_a_distance_and_are_shared() {
        let server = Arc::new(FakeServer::default());
        let client = connect(&server, Duration::ZERO).await;
        let syncs = server.syncs.load(Ordering::SeqCst);
        let connected = Instant::now();
        let force = || client.force_refresh(connected);
        let (a, b, c) = tokio::join!(force(), force(), force());
        assert!(a.is_ok() && b.is_ok() && c.is_ok());
        assert!(connected.elapsed() > FORCED_PAUSE - Duration::from_secs(1));
        assert_eq!(server.syncs.load(Ordering::SeqCst), syncs + 1);
    }

    /// The value may have been changed after the server was asked, but before it answered.
    #[tokio::test]
    async fn a_refresh_that_was_already_running_does_not_count_as_forced() {
        let server = Arc::new(FakeServer::default());
        let client = connect(&server, Duration::ZERO).await;
        let syncs = server.syncs.load(Ordering::SeqCst);
        let forced_at = Instant::now();
        {
            let mut session = client.inner.write().await;
            session.last_refresh_at = forced_at + Duration::from_millis(1);
            assert!(session.vault.as_ref().unwrap().requested_at < forced_at);
        }
        client.force_refresh(forced_at).await.unwrap();
        assert_eq!(server.syncs.load(Ordering::SeqCst), syncs + 1);
    }

    #[tokio::test]
    async fn failed_refreshes_count_for_the_time_between_refreshes() {
        let server = Arc::new(FakeServer::default());
        let mut client = connect(&server, Duration::ZERO).await;
        client.cache.min_refresh_interval = Duration::from_secs(1);
        time::sleep(Duration::from_millis(1100)).await;
        // The last success is long enough ago now, but the failure is not.
        server.removed.store(true, Ordering::SeqCst);
        assert!(client.refresh_vault_cache().await.is_err());
        let syncs = server.syncs.load(Ordering::SeqCst);
        for _ in 0..3 {
            assert!(read(&client).await.is_err());
        }
        assert_eq!(server.syncs.load(Ordering::SeqCst), syncs);
    }

    #[tokio::test]
    async fn a_removal_counts_even_if_the_login_fails_then() {
        let server = Arc::new(FakeServer::default());
        let client = connect(&server, Duration::ZERO).await;
        server.upgraded.store(true, Ordering::SeqCst);
        server.removed.store(true, Ordering::SeqCst);
        server.no_login.store(true, Ordering::SeqCst);
        assert!(client.refresh_vault_cache().await.is_err());
        server.down.store(true, Ordering::SeqCst);
        let err = read(&client).await.unwrap_err();
        assert!(matches!(err, VaultError::NotAMember), "{err}");
    }

    #[tokio::test]
    async fn a_miss_reports_a_removal_it_finds() {
        let server = Arc::new(FakeServer::default());
        let client = connect(&server, Duration::ZERO).await;
        server.removed.store(true, Ordering::SeqCst);
        let request = SecretRequest {
            name: "missing".into(),
            source: SecretSource::Default,
        };
        let err = client
            .fetch_secrets("my-app", &[request])
            .await
            .unwrap_err();
        assert!(matches!(err, VaultError::NotAMember), "{err}");
    }

    #[tokio::test]
    async fn a_key_that_does_not_fit_leads_to_a_new_login() {
        let server = Arc::new(FakeServer::default());
        let client = connect(&server, Duration::ZERO).await;
        // The state after a login that was followed by a key change before the sync.
        client.inner.write().await.profile_key = None;
        server.upgraded.store(true, Ordering::SeqCst);
        assert!(client.refresh_vault_cache().await.is_err());
        client.refresh_vault_cache().await.unwrap();
        assert_eq!(read(&client).await.unwrap(), "new");
    }

    #[tokio::test]
    async fn a_server_that_turns_logins_away_gets_a_pause() {
        for status in [403, 429] {
            let server = Arc::new(FakeServer::default());
            // Every refresh of the vault has to renew the token.
            server.expires_in.store(1, Ordering::SeqCst);
            let client = connect(&server, Duration::ZERO).await;
            server.turns_away.store(status, Ordering::SeqCst);
            let limited = |e: &VaultError| matches!(e, VaultError::Auth(AuthError::RateLimited));

            let before = server.logins.load(Ordering::SeqCst);
            assert!(limited(&client.refresh_vault_cache().await.unwrap_err()));
            // One to renew the token, one with the password.
            assert_eq!(server.logins.load(Ordering::SeqCst), before + 2);
            assert!(limited(&client.refresh_vault_cache().await.unwrap_err()));
            assert_eq!(server.logins.load(Ordering::SeqCst), before + 3);
        }
    }

    #[tokio::test]
    async fn a_refused_password_is_not_offered_again_but_a_changed_one_is() {
        let directory = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir(&directory).unwrap();
        let file = directory.join("VAULTWARDEN_PASSWORD");
        std::fs::write(&file, "pw").unwrap();
        let server = Arc::new(FakeServer::default());
        // Every refresh of the vault has to renew the token.
        server.expires_in.store(1, Ordering::SeqCst);
        let source = CredentialSource::Directory(directory.clone());
        let client = connect_with(&server, Duration::ZERO, source).await;

        server.refuses.store(true, Ordering::SeqCst);
        std::fs::write(&file, "wrong").unwrap();
        let logins = |s: &FakeServer| s.logins.load(Ordering::SeqCst);
        let before = logins(&server);
        let err = client.refresh_vault_cache().await.unwrap_err();
        assert!(matches!(err, VaultError::Auth(AuthError::Refused)), "{err}");
        // One to renew the token, one with the password.
        assert_eq!(logins(&server), before + 2);
        let err = client.refresh_vault_cache().await.unwrap_err();
        assert!(
            matches!(err, VaultError::Auth(AuthError::RefusedBefore)),
            "{err}"
        );
        assert_eq!(logins(&server), before + 3);

        std::fs::write(&file, "pw").unwrap();
        let err = client.refresh_vault_cache().await.unwrap_err();
        assert!(matches!(err, VaultError::Auth(AuthError::Refused)), "{err}");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn an_absurd_token_lifetime_does_not_stop_the_operator() {
        let server = Arc::new(FakeServer::default());
        server.expires_in.store(u64::MAX, Ordering::SeqCst);
        let client = connect(&server, Duration::ZERO).await;
        client.re_authenticate().await.unwrap();
        assert_eq!(read(&client).await.unwrap(), "old");
    }

    #[tokio::test]
    async fn a_wrong_password_next_to_an_api_key_counts_as_refused() {
        let server = Arc::new(FakeServer::default());
        let url = server.clone().serve().await;
        server::tests::install_crypto();
        let account = Account::new(login(CredentialSource::Fixed(Credentials {
            password: "wrong".into(),
            api_key: Some(("user.1".into(), "secret".into())),
        })));
        let connection = Server::new(&url, true, None).unwrap();
        let err = account.log_in(&connection).await.err().unwrap();
        assert!(matches!(err, AuthError::WrongPassword(_)), "{err}");
        let err = account.log_in(&connection).await.err().unwrap();
        assert!(matches!(err, AuthError::RefusedBefore), "{err}");
        assert_eq!(server.logins.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_refused_login_at_startup_is_waited_out() {
        let server = Arc::new(FakeServer::default());
        server.refuses.store(true, Ordering::SeqCst);
        let url = server.clone().serve().await;
        server::tests::install_crypto();
        let directory = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir(&directory).unwrap();
        let file = directory.join("VAULTWARDEN_PASSWORD");
        std::fs::write(&file, "old").unwrap();

        let start = initialize_vault_client(
            Server::new(&url, true, None).unwrap(),
            ORG,
            login(CredentialSource::Directory(directory.clone())),
            CachePolicy {
                min_refresh_interval: Duration::ZERO,
                max_age: Duration::from_secs(3600),
            },
            Arc::new(Metrics::default()),
        );
        tokio::pin!(start);
        // Many checks, and far shorter than the pause.
        let result = time::timeout(Duration::from_secs(3), &mut start).await;
        assert!(result.is_err(), "gave up");
        assert_eq!(server.logins.load(Ordering::SeqCst), 1);

        server.refuses.store(false, Ordering::SeqCst);
        std::fs::write(&file, "pw").unwrap();
        let client = time::timeout(Duration::from_secs(10), start).await;
        assert!(client.expect("still waits").is_ok());
        assert_eq!(server.logins.load(Ordering::SeqCst), 2);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
