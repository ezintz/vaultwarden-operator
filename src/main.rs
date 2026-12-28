//! Vaultwarden Kubernetes operator entrypoint.
//!
//! Reads configuration from environment, then runs:
//! - Health probe server on :8081 (started early so standby replicas pass probes)
//! - Leader election via a `coordination.k8s.io/v1` Lease
//! - Once leader: Vaultwarden authentication, background token/cache refresh, and
//!   the Kubernetes controller (VaultwardenSecret reconciler)
//!
//! When leadership is lost the process exits, which causes Kubernetes to restart
//! the pod. It will re-contend for leadership as a fresh standby, avoiding
//! split-brain scenarios without needing in-process state cleanup.

mod controller;
mod crd;
mod duration;
mod health;
mod leader;
mod metrics;
mod migrate;
mod scope;
mod vault;

use std::{future::Future, sync::Arc, time::Duration};

use futures::{
    future::{join_all, try_join_all},
    FutureExt, StreamExt, TryStreamExt,
};
use kube::{
    api::ListParams,
    runtime::{controller::Controller, predicates, reflector, watcher, Predicate, WatchStreamExt},
    Client,
};
use tracing::{info, warn};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

use controller::{
    error_policy, force_sync_predicate, reconcile, uid_predicate, Context, FailedForcedSyncs,
    RetryBackoff,
};
use crd::VaultwardenSecret;
use metrics::Metrics;
use scope::Scope;
use vault::{
    api_key, initialize_vault_client, CachePolicy, CredentialSource, Credentials, Login, Server,
};

/// Default vault cache refresh interval. Reconciles read the in-memory cache; this
/// controls how fresh that cache is (independent of per-CR `spec.syncInterval`).
/// Overridable via `VAULT_CACHE_REFRESH_INTERVAL`.
const DEFAULT_VAULT_CACHE_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

/// Default age from which on the cached vault is no longer read.
/// Overridable via `VAULT_CACHE_MAX_AGE`.
const DEFAULT_VAULT_CACHE_MAX_AGE: Duration = Duration::from_secs(5 * 60);

/// Default cooldown between on-demand vault re-syncs triggered by a cache miss.
/// Overridable via `VAULT_CACHE_MIN_REFRESH_INTERVAL`.
const DEFAULT_VAULT_CACHE_MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// How long running reconciles may take to finish after SIGTERM. Together with releasing
/// the lease (up to 5s) this fits in the pod's termination grace period of 10s.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(4);

/// Pause before the next try in a listed namespace that the operator can't work in yet.
const NAMESPACE_RETRY: Duration = Duration::from_secs(30);

/// How long the check of a namespace at startup may hold up the others.
const ACCESS_TIMEOUT: Duration = Duration::from_secs(10);

/// How many resources are synced at a time. Each holds decrypted values until it is done.
const MAX_SYNCS: usize = 10;

/// Read a duration from an environment variable, falling back to `default` when the
/// variable is unset, empty, or fails to parse (a parse failure is logged and does not
/// prevent startup).
fn env_duration(key: &str, default: Duration) -> Duration {
    match std::env::var(key) {
        Ok(v) if !v.is_empty() => match duration::parse_duration(&v) {
            Ok(d) if !d.is_zero() => d,
            Ok(_) => {
                warn!(key, value = %v, "duration must be positive; using default");
                default
            }
            Err(e) => {
                warn!(key, value = %v, err = %e, "invalid duration; using default");
                default
            }
        },
        _ => default,
    }
}

fn required_env(key: &str) -> anyhow::Result<String> {
    std::env::var(key).map_err(|_| anyhow::anyhow!("required env var {key} is not set"))
}

fn optional_env(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|s| !s.is_empty())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Tracing setup: respects RUST_LOG env var; defaults to info.
    tracing_subscriber::registry()
        .with(EnvFilter::from_default_env().add_directive("info".parse()?))
        .with(tracing_subscriber::fmt::layer())
        .init();

    info!(
        version = env!("CARGO_PKG_VERSION"),
        "starting vaultwarden-operator"
    );

    // The TLS library leaves the choice of crypto provider to us; kube uses ring as well.
    // It is deprecated only for lacking post-quantum key exchange. The alternative,
    // aws-lc-rs, would add a large C build.
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("no other TLS crypto provider is installed");

    // ---------------------------------------------------------------------------
    // Kubernetes client (early — needed for leader election and health probes)
    // ---------------------------------------------------------------------------
    let kube_client = Client::try_default().await?;

    // ---------------------------------------------------------------------------
    // Health probe server — started BEFORE leader election so standby replicas
    // pass liveness/readiness probes while waiting for the lease.
    // ---------------------------------------------------------------------------
    let metrics = Arc::new(Metrics::default());
    let health_port = match optional_env("HEALTH_PORT") {
        Some(port) => port
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid HEALTH_PORT {port:?}: {e}"))?,
        None => health::DEFAULT_PORT,
    };
    let health_listener = health::bind(health_port).await?;
    tokio::spawn(health::serve(health_listener, metrics.clone()));

    // ---------------------------------------------------------------------------
    // Leader election
    //
    // Block until this replica acquires the Lease. Standby replicas loop here,
    // checking the lease every few seconds. SIGTERM while waiting causes a clean
    // exit (handled inside `leader::acquire`).
    //
    // Once `acquire` returns, this process is the active leader.
    // ---------------------------------------------------------------------------
    let leader_cfg = leader::LeaderConfig::from_env(&kube_client);
    let leadership = leader::acquire(kube_client.clone(), &leader_cfg).await;
    let lease_lock = Arc::new(leadership.lock);

    // ---------------------------------------------------------------------------
    // Lease renewal task
    //
    // Started right after winning the lease: startup below (vault login with retries,
    // migration) can outlast the lease TTL, and a second replica would take over.
    //
    // When leadership is lost (or can't be renewed in time) `keep_renewing` returns,
    // signalling via a oneshot channel so the operator exits.
    // ---------------------------------------------------------------------------
    let (lease_lost_tx, lease_lost_rx) = tokio::sync::oneshot::channel::<()>();
    let lease_lock_renew = lease_lock.clone();
    let renewal = tokio::spawn(async move {
        leader::keep_renewing(&lease_lock_renew, leadership.renewed_at, &leader_cfg).await;
        let _ = lease_lost_tx.send(());
    });

    let signal = sigterm_or_ctrlc().boxed().shared();
    let work = async {
        info!("running as leader; initializing vault client");
        let started = tokio::select! {
            started = start(&kube_client, leadership.lease_uid, metrics) => started?,
            _ = signal.clone() => return Ok(()),
        };
        run_controllers(started, signal.clone()).await
    };
    let out_of_time = async {
        signal.clone().await;
        info!("signal received; shutting down");
        tokio::time::sleep(SHUTDOWN_TIMEOUT).await;
    };

    let result = tokio::select! {
        // A successor may start soon, so stop at once: dropping the controller aborts
        // running reconciles. The lease isn't ours to release anymore.
        _ = lease_lost_rx => {
            warn!("leadership lost; exiting");
            return Ok(());
        }
        result = work => result,
        _ = out_of_time => {
            warn!("reconciles still running at the shutdown timeout; aborting them");
            Ok(())
        }
    };

    // Best-effort step-down, so that a successor can acquire the lease immediately. Renewal
    // stops first, or it could extend the lease again.
    renewal.abort();
    let _ = renewal.await;
    leader::step_down(&lease_lock).await;

    result
}

/// What `start` hands over to `run_controllers`.
struct Started {
    ctx: Context,
    scope: Scope,
    cache_refresh_interval: Duration,
}

/// Everything the leader does before a controller can run: read the configuration and log
/// in to Vaultwarden.
async fn start(
    kube_client: &Client,
    device_id: String,
    metrics: Arc<Metrics>,
) -> anyhow::Result<Started> {
    // ---------------------------------------------------------------------------
    // Configuration from environment (only read after becoming leader so standby
    // pods don't need vault credentials or establish Vaultwarden sessions)
    // ---------------------------------------------------------------------------
    let scope = Scope::parse(&required_env("WATCH_NAMESPACES")?)
        .map_err(|e| anyhow::anyhow!("invalid WATCH_NAMESPACES: {e}"))?;
    match &scope {
        Scope::Cluster => info!("working in all namespaces"),
        Scope::Namespaces(names) if names.is_empty() => {
            warn!("no namespace is listed, so nothing is synced")
        }
        Scope::Namespaces(names) => info!(?names, "working in the listed namespaces"),
    }
    let authority = optional_env("VAULTWARDEN_CA_FILE")
        .map(|file| std::fs::read(&file).map_err(|e| anyhow::anyhow!("cannot read {file}: {e}")))
        .transpose()?;
    let server = Server::new(
        &required_env("VAULTWARDEN_URL")?,
        match optional_env("VAULTWARDEN_ALLOW_HTTP").as_deref() {
            None | Some("false") => false,
            Some("true") => true,
            Some(_) => anyhow::bail!("VAULTWARDEN_ALLOW_HTTP must be true or false"),
        },
        authority.as_deref(),
    )
    .map_err(|e| anyhow::anyhow!("VAULTWARDEN_URL or VAULTWARDEN_CA_FILE: {e}"))?;
    let organization = uuid::Uuid::parse_str(required_env("VAULTWARDEN_ORGANIZATION_ID")?.trim())
        .map_err(|e| anyhow::anyhow!("invalid VAULTWARDEN_ORGANIZATION_ID: {e}"))?
        .to_string();
    let vault_email = required_env("VAULTWARDEN_EMAIL")?;
    let credentials = match optional_env("VAULTWARDEN_CREDENTIALS_DIR") {
        Some(directory) => CredentialSource::Directory(directory.into()),
        None => CredentialSource::Fixed(Credentials {
            password: required_env("VAULTWARDEN_PASSWORD")?,
            api_key: api_key(
                optional_env("VAULTWARDEN_CLIENT_ID"),
                optional_env("VAULTWARDEN_CLIENT_SECRET"),
            ),
        }),
    };

    let cache_refresh_interval = env_duration(
        "VAULT_CACHE_REFRESH_INTERVAL",
        DEFAULT_VAULT_CACHE_REFRESH_INTERVAL,
    );
    let cache_min_refresh_interval = env_duration(
        "VAULT_CACHE_MIN_REFRESH_INTERVAL",
        DEFAULT_VAULT_CACHE_MIN_REFRESH_INTERVAL,
    );
    // Falling back to the default could read from an older copy than the administrator wants.
    let cache_max_age = match optional_env("VAULT_CACHE_MAX_AGE") {
        Some(age) => duration::parse_duration(&age)
            .map_err(|e| anyhow::anyhow!("invalid VAULT_CACHE_MAX_AGE {age:?}: {e}"))?,
        None => DEFAULT_VAULT_CACHE_MAX_AGE,
    };
    if cache_max_age <= cache_refresh_interval {
        anyhow::bail!(
            "VAULT_CACHE_MAX_AGE ({cache_max_age:?}) must be longer than \
             VAULT_CACHE_REFRESH_INTERVAL ({cache_refresh_interval:?}), or the vault could \
             not be read between two refreshes"
        );
    }
    info!(
        ?cache_max_age,
        ?cache_refresh_interval,
        ?cache_min_refresh_interval,
        "vault cache refresh intervals configured"
    );

    metrics.set_leader(cache_refresh_interval);

    // Without the v1 CRD a controller would wait forever while looking healthy. Exiting
    // makes the problem visible, and the restart picks up a CRD applied in the meantime.
    // A listed namespace that can't be read has to wait instead, so that it doesn't stop
    // the others; a missing one is an empty list.
    let parts = scope.parts();
    let checks = parts.iter().map(|namespace| async {
        let check = check_access(kube_client, namespace.as_deref());
        match tokio::time::timeout(ACCESS_TIMEOUT, check).await {
            Ok(Err(e)) if namespace.is_none() || is_not_found(&e) => Some(e),
            _ => None,
        }
    });
    if let Some(e) = join_all(checks).await.into_iter().flatten().next() {
        anyhow::bail!(
            "cannot list VaultwardenSecrets as secrets.vaultwarden.io/v1; is the CRD of \
             this operator version installed? {e}"
        );
    }

    // ---------------------------------------------------------------------------
    // Vault client init (fails fast → process exits if Vaultwarden is unreachable)
    // ---------------------------------------------------------------------------
    let vault_client = initialize_vault_client(
        server,
        &organization,
        Login {
            email: vault_email,
            credentials,
            device_id,
        },
        CachePolicy {
            min_refresh_interval: cache_min_refresh_interval,
            max_age: cache_max_age,
        },
        metrics.clone(),
    )
    .await?;

    info!("vault client ready");

    if scope == Scope::Cluster {
        migrate(kube_client, None).await?;
    }

    Ok(Started {
        ctx: Context {
            client: kube_client.clone(),
            vault: vault_client,
            metrics,
            retries: RetryBackoff::default(),
            failed_forced_syncs: FailedForcedSyncs::default(),
            syncs: tokio::sync::Semaphore::new(MAX_SYNCS),
        },
        scope,
        cache_refresh_interval,
    })
}

async fn check_access(client: &Client, namespace: Option<&str>) -> kube::Result<()> {
    scope::api::<VaultwardenSecret>(client.clone(), namespace)
        .list_metadata(&ListParams::default().limit(1))
        .await
        .map(|_| ())
}

fn is_not_found(e: &kube::Error) -> bool {
    matches!(e, kube::Error::Api(e) if e.code == 404)
}

/// Rewrite resources that still use the pre-1.0 `vaultwardenSecret` alias before a
/// controller reads them as v1, which requires `secretName`.
async fn migrate(client: &Client, namespace: Option<&str>) -> anyhow::Result<()> {
    let migrated = migrate::migrate_legacy_alias(client.clone(), namespace)
        .await
        .map_err(|e| anyhow::anyhow!("VaultwardenSecret migration failed: {e}"))?;
    if migrated > 0 {
        info!(
            count = migrated,
            "migrated VaultwardenSecrets from the vaultwardenSecret alias"
        );
    }
    Ok(())
}

/// Run the background refreshes and the controllers until `shutdown` resolves.
async fn run_controllers(
    started: Started,
    shutdown: impl Future<Output = ()> + Clone + Send + Sync + 'static,
) -> anyhow::Result<()> {
    let Started {
        ctx,
        scope,
        cache_refresh_interval,
    } = started;

    // ---------------------------------------------------------------------------
    // Background tasks: token refresh + vault cache refresh
    // ---------------------------------------------------------------------------
    // Use a watch channel as a cancellation signal.
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let vc_token = ctx.vault.clone();
    let token_rx = shutdown_rx.clone();
    tokio::spawn(async move {
        vc_token.start_token_refresh(token_rx).await;
    });

    let vc_cache = ctx.vault.clone();
    let cache_rx = shutdown_rx.clone();
    tokio::spawn(async move {
        vc_cache
            .start_vault_cache_refresh(cache_refresh_interval, cache_rx)
            .await;
    });

    // ---------------------------------------------------------------------------
    // Controllers: one for each listed namespace, or a single one for the cluster
    // ---------------------------------------------------------------------------
    let ctx = Arc::new(ctx);
    let controllers = scope.parts().into_iter().map(|namespace| async {
        run_controller(ctx.clone(), namespace, shutdown.clone()).await;
        // Otherwise its namespace would silently no longer be served.
        anyhow::ensure!(
            shutdown.clone().now_or_never().is_some(),
            "a controller stopped unexpectedly"
        );
        Ok(())
    });
    try_join_all(controllers).await?;
    // With no namespace listed there is nothing to wait for but the end.
    shutdown.clone().await;

    info!("controllers stopped; shutting down background tasks");
    let _ = shutdown_tx.send(true);
    Ok(())
}

/// Watch one namespace, or with `None` the cluster, until `shutdown` resolves.
async fn run_controller(
    ctx: Arc<Context>,
    namespace: Option<String>,
    shutdown: impl Future<Output = ()> + Clone + Send + Sync + 'static,
) {
    let namespace = namespace.as_deref();
    if let Some(name) = namespace {
        let ready = async {
            loop {
                let result = match check_access(&ctx.client, namespace).await {
                    Ok(()) => migrate(&ctx.client, namespace).await,
                    Err(e) => Err(e.into()),
                };
                let Err(e) = result else { break };
                warn!(namespace = name, err = %e, "cannot work in this namespace yet; retrying");
                tokio::time::sleep(NAMESPACE_RETRY).await;
            }
        };
        tokio::select! {
            _ = ready => {}
            _ = shutdown.clone() => return,
        }
    }

    info!(namespace = namespace.unwrap_or("*"), "starting controller");
    let vws_api = scope::api::<VaultwardenSecret>(ctx.client.clone(), namespace);
    let secrets_api =
        scope::api::<k8s_openapi::api::core::v1::Secret>(ctx.client.clone(), namespace);

    // Use a combined predicate to filter the VaultwardenSecret watch stream.
    // This prevents the controller from re-reconciling on its own status writes,
    // which would otherwise cause a hot reconcile loop (status patch → watch event
    // → immediate re-reconcile → status patch → …).
    //
    // force_sync_predicate additionally lets the force-sync annotation through (and only
    // that annotation), so `kubectl annotate vws <name> secrets.vaultwarden.io/force-sync=1`
    // triggers an immediate reconcile. Status writes don't touch it either.
    let (reader, writer) = reflector::store();
    let store = reader.clone();
    // Small pages: a namespace could hold hundreds of objects with 256 KiB of annotations each.
    let watch = watcher::Config::default().page_size(50);
    let vws_stream = watcher(vws_api, watch.clone())
        .default_backoff()
        .reflect(writer)
        .inspect_ok({
            let (ctx, reader) = (ctx.clone(), reader.clone());
            let namespace = namespace.map(str::to_string);
            move |event| match event {
                watcher::Event::Delete(vws) => ctx.forget(
                    vws.metadata.namespace.as_deref(),
                    vws.metadata.name.as_deref(),
                ),
                // After an interruption of the watch, deletions in between show only here.
                watcher::Event::InitDone => ctx.retain(namespace.as_deref(), |ns, name| {
                    reader
                        .get(&reflector::ObjectRef::new(name).within(ns))
                        .is_some()
                }),
                _ => {}
            }
        })
        .applied_objects()
        .predicate_filter(
            predicates::generation
                .combine(uid_predicate)
                .combine(force_sync_predicate),
        );

    Controller::for_stream(vws_stream, reader)
        // Fetches the metadata only, not the data of the cluster's Secrets.
        .owns(secrets_api, watch)
        .with_config(kube::runtime::controller::Config::default().concurrency(MAX_SYNCS as u16))
        .graceful_shutdown_on(shutdown)
        .run(reconcile, error_policy, ctx.clone())
        .for_each(|result| {
            match result {
                Ok((obj, _)) => {
                    // Deleted during the sync, which has recorded it again.
                    if store.get(&obj).is_none() {
                        ctx.forget(obj.namespace.as_deref(), Some(&obj.name));
                    }
                    tracing::debug!(?obj, "reconciled")
                }
                // ObjectNotFound fires when a requeue fires after the CR is already gone from
                // the store (benign race on deletion); log at debug to avoid spurious warnings.
                Err(kube::runtime::controller::Error::ObjectNotFound(gone)) => {
                    ctx.forget(gone.namespace.as_deref(), Some(&gone.name));
                    tracing::debug!(%gone, "reconcile skipped: object no longer in store")
                }
                Err(e) => tracing::warn!(err = %e, "reconcile error"),
            }
            std::future::ready(())
        })
        .await;
}

/// Returns a future that resolves on SIGTERM (unix) or ctrl-c.
async fn sigterm_or_ctrlc() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut s) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = s.recv() => return,
                _ = tokio::signal::ctrl_c() => return,
            }
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
