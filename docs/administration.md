# Run the operator

For whoever installs the operator and looks after it.

## Which namespaces may ask

An administrator registers a namespace before its applications can ask for anything, like a project in Argo CD.
Registering takes two things: the namespace in the chart's values, and a collection with its name that the
operator's account can view.

```yaml
scope:
  namespaces: [my-app, other-app]   # default: none
```

- **Kubernetes enforces the list**: with the chart's own rights (`rbac.create`), the operator has rights in these namespaces only. Somebody who takes over the
  operator can read and change the Secrets there, and act as the service accounts there, but not elsewhere. They
  also get every collection the operator's account can view. Don't list a namespace whose service accounts may
  change the whole cluster, such as `kube-system`, or the operator's own.
- **A `VaultwardenSecret` in any other namespace is ignored** and shows no status, because the operator cannot see
  it.
- **Adding a namespace** restarts the operator; existing Secrets stay. The namespace has to exist first, or
  Helm refuses the change.
- **Removing one** leaves its Secrets as they are, but nothing updates them any more, and `READY` keeps its last
  value. Deleting a `VaultwardenSecret` there still deletes its Secret. Right after the upgrade from 1.x, wait until
  the namespace's resources have [lost their old finalizer](migration.md#upgrading-to-200).
- **Several applications in one namespace** are not kept apart: whoever may create a `VaultwardenSecret` there gets
  the whole collection. Give those that need it a namespace of their own.

`scope.mode: ClusterWide` makes the operator work in all namespaces. It may then read and change every Secret in the
cluster.

## Vault cache refresh

Reconciles never hit Vaultwarden directly — they read an in-memory cache that is
re-synced in the background. Three settings control this, all set as environment
variables on the operator (see `vault.cacheRefreshInterval`,
`vault.cacheMaxAge` and `vault.minRefreshInterval` in the Helm chart's `values.yaml`):

- `VAULT_CACHE_REFRESH_INTERVAL` (default `1m`) — how often the whole vault is
  re-fetched in the background. This is independent of each CR's own `syncInterval`,
  which only controls how often the *already-cached* data is re-applied to the
  managed `Secret`.
- `VAULT_CACHE_MAX_AGE` (default `5m`) — how old the cache may get before nothing is read from it
  anymore (see [Outages](#outages)). It must be longer than the refresh interval.
- `VAULT_CACHE_MIN_REFRESH_INTERVAL` (default `30s`) — when a lookup misses (the item
  or the namespace's collection isn't in the cache yet), the operator
  triggers one on-demand re-sync and retries before failing, so a just-created or
  just-moved item can become visible in seconds rather than waiting for the next
  background refresh. This cooldown caps how often that on-demand refresh can fire,
  so a batch of CRs failing at once collapses into a single extra `/api/sync` call.

Two collections or two items with the same name are a naming conflict, not staleness, so they fail
immediately without triggering a refresh.

## Outages

The operator **never deletes or changes a `Secret` because it can't read the vault**. Applications keep
the values they have.

| What happens | What the operator does |
|---|---|
| Vaultwarden can't be reached, or refuses the login | Uses its copy of the vault until that is 5 minutes old (`VAULT_CACHE_MAX_AGE`). Then syncs fail |
| The operator's account is no longer in the organization | Drops its copy at the next refresh. Syncs fail from then on |
| A collection or an entry is gone, or no longer visible to the account | The sync of what uses it fails after the next refresh |

Resources that failed in the first two cases sync again within about two minutes after the cause is gone,
all others at their next `syncInterval`, without a restart. After a refused login it can take ten minutes, if
the credentials stay the same (see [Change the operator's password](#change-the-operators-password)). To take a value away
from an application, delete its `VaultwardenSecret`, and change the value where it is used.

## Change the operator's password

Change it in Vaultwarden, then in the operator's credentials Secret. No restart is needed: Kubernetes
passes the new Secret on within about a minute, and the operator reads it for the next login. Until it has
logged in, the operator uses its last copy of the vault. Syncs only fail if that gets older than
`VAULT_CACHE_MAX_AGE` before then, and existing Secrets stay either way. One line break at the end of a value is ignored. The same goes for the API key. A new address,
email or certificate authority needs a restart.

After a refused login the operator offers the same password again only after 1, 2, 4, 8 and then every 10
minutes, also at startup. A changed one is tried at the next refresh. A restart tries at once.
If Vaultwarden or a proxy before it turns logins away (429 or 403), the operator waits a minute.

## Force refresh

To re-sync a secret right now — e.g. just after rotating a value in Vaultwarden — annotate
its `VaultwardenSecret`:

```sh
kubectl annotate vws my-secret secrets.vaultwarden.io/force-sync=1

# or everything in a namespace
kubectl annotate vws -n my-namespace --all secrets.vaultwarden.io/force-sync=1
```

The operator re-fetches the vault from Vaultwarden (bypassing both the cache and the
`VAULT_CACHE_MIN_REFRESH_INTERVAL` cooldown), rewrites the managed `Secret`, updates
`status`, and then **removes the annotation** — so the exact same command works again next
time, with no `--overwrite` and no unique value needed (the value is ignored). Requests that
wait at the same time share one `/api/sync` call, and forced calls are at least five seconds apart, so a namespace with
many CRs takes a little longer: ten are synced at a time. If the forced refresh fails, the
CR goes `Ready=false` with the reason in `status.lastSyncError`.

## Monitoring

If the vault can't be read for longer than `VAULT_CACHE_MAX_AGE`, resources go `Ready=false` at their
next sync. The metrics show it earlier.

`/metrics` on port 8081 serves Prometheus metrics. They include the names and namespaces of your
`VaultwardenSecret`s, but no vault data, so the network policy lets nobody in until you list your monitoring in
`networkPolicy.monitoring`. Only the leader reports more than the first one:

| Metric | Meaning |
|---|---|
| `vaultwarden_operator_leader` | 1 on the leader, 0 on standby replicas |
| `vaultwarden_operator_vault_last_refresh_timestamp_seconds` | Last successful fetch from Vaultwarden |
| `vaultwarden_operator_vault_refresh_interval_seconds` | Configured background fetch interval |
| `vaultwarden_operator_vault_refresh_failures_total` | Failed fetches from Vaultwarden |
| `vaultwarden_operator_syncs_total{result}` | Syncs by result: `success` or `error` |
| `vaultwarden_operator_secret_ready{namespace,name}` | Whether the last sync of this resource succeeded |
| `vaultwarden_operator_secret_last_success_timestamp_seconds{namespace,name}` | Last successful sync since this leader started |

Useful alert expressions:

```promql
# The copy of the vault is stale.
time() - vaultwarden_operator_vault_last_refresh_timestamp_seconds
  > 3 * vaultwarden_operator_vault_refresh_interval_seconds

# A resource doesn't sync.
vaultwarden_operator_secret_ready == 0

# No replica is running as leader.
absent(vaultwarden_operator_leader == 1)
```

The operator also publishes Kubernetes Events on a `VaultwardenSecret` when its sync starts failing,
fails for a different reason, or recovers. `kubectl describe vws <name>` shows them.

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `VAULTWARDEN_URL` | ✅ | Base URL of your Vaultwarden instance, with `https://` |
| `VAULTWARDEN_ALLOW_HTTP` | ❌ | `true` allows an address with `http://`. Everyone between the operator and Vaultwarden can then read the login and change the answers |
| `VAULTWARDEN_CA_FILE` | ❌ | File with the certificate authority (PEM) of your Vaultwarden. Then no other authority is trusted |
| `VAULTWARDEN_ORGANIZATION_ID` | ✅ | ID of the organization to read (see [One collection per namespace](usage.md#one-collection-per-namespace)) |
| `WATCH_NAMESPACES` | ✅ | Namespaces to work in, separated by commas, or `*` for all. The chart sets it from `scope`, together with the rights |
| `VAULTWARDEN_EMAIL` | ✅ | Login email |
| `VAULTWARDEN_CREDENTIALS_DIR` | ❌ | Directory with the next three as files, read again for every login. The chart uses it. Without it, they are environment variables, and a change needs a restart |
| `VAULTWARDEN_PASSWORD` | ✅ | Login password |
| `VAULTWARDEN_CLIENT_ID` | ❌ | API key client ID (bypasses 2FA) |
| `VAULTWARDEN_CLIENT_SECRET` | ❌ | API key client secret (bypasses 2FA) |
| `RUST_LOG` | ❌ | Log level (default: `info`) |

## Notes

- **Leader election** — you can run several replicas for high availability. One is active; the others take over if it goes away.
- **All-or-nothing fetch** — if any vault item listed in a CR is not found, the entire sync fails and no partial Secret is written.
- **Vault cache** — refreshed in the background every minute. Reconciles read from this cache (no per-reconcile HTTP sync). Its entries stay encrypted; a sync decrypts only those of its namespace's collection. The key is in memory too, so this limits what a bug can mix up, not what someone who can read the operator's memory gets.
- **Connection to Vaultwarden** — its certificate is checked against the CA certificates in the image, or only against yours (`VAULTWARDEN_CA_FILE`). Redirects are not followed, and proxy settings in the environment are ignored.
- **Limits** — a vault may have 48 MiB, as sent by Vaultwarden, and one entry 4 MiB. A larger vault is not read; a larger entry is left out, and the log names its ID. An account may see 50,000 entries, in all its organizations. Its key derivation may be PBKDF2 with 5,000 to 2,000,000 iterations, or Argon2id with 2 to 10 iterations, 15 to 128 MiB and a parallelism of 1 to 16. Ten resources are synced at a time, and one of them decrypts. `syncInterval` is at most a year (`8760h`).
- **Many resources** — the operator keeps every `VaultwardenSecret` in memory, so a namespace that may create any number of them can exhaust it. Where you don't trust one that far, a `ResourceQuota` with `count/vaultwardensecrets.secrets.vaultwarden.io` limits them.
- **Logs** — neither the log nor the status of a resource repeats what Vaultwarden answered, except for the IDs of entries and collections, and the names in a certificate that does not fit.
- The operator does **not** expose vault data over HTTP — the server on `:8081` has only `/healthz`, `/readyz`, and `/metrics`.
