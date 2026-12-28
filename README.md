# vaultwarden-operator

A Kubernetes operator that writes entries of [Vaultwarden](https://github.com/dani-garcia/vaultwarden)
into native Kubernetes `Secret` objects. Each namespace gets the entries of its own collection and
nothing else.

A fork of [jordanruthe/vaultwarden-operator](https://github.com/jordanruthe/vaultwarden-operator), written in
Rust with [kube-rs](https://github.com/kube-rs/kube). It keeps the resource `VaultwardenSecret` and adds that
isolation, a strict handling of outages, and limits for what a server can do to the operator. Coming from the
original, read [Upgrading to 2.0.0](#upgrading-to-200). Not an official project of Vaultwarden or Bitwarden.

Accounts with either encryption work: the older one, and "V2", the default for accounts created since
Vaultwarden 1.38.

## Quick start

You need Helm and Kubernetes 1.25 or newer. The commands are for `bash`, and use an application
in an existing namespace `my-app`.

### 1. Vaultwarden

- Make an organization for the cluster, with one collection per namespace. The collection has exactly the
  namespace's name.
- Make an account for the operator, with a long random password. Invite it to that organization only, let it
  view the collections, and confirm it. With two-step login it also needs its API key, from its
  account settings under *Security*, *Keys*.
- The operator later gets a list of the namespaces it works in; see [Which namespaces may ask](#which-namespaces-may-ask).
- For this example, put a login called `database` with a password into the collection `my-app`.

### 2. The operator's login

`$ORGANIZATION` is the organization's ID, which is in the address of its page in the web vault. The password
is in a file, so that it doesn't end up in the shell's history:

```sh
ORGANIZATION=00000000-0000-0000-0000-000000000000   # yours
kubectl create namespace vaultwarden-operator-system
kubectl label namespace vaultwarden-operator-system pod-security.kubernetes.io/enforce=restricted
kubectl create secret generic vaultwarden-operator-credentials \
  --namespace vaultwarden-operator-system \
  --from-literal=VAULTWARDEN_URL=https://vault.example.com \
  --from-literal=VAULTWARDEN_EMAIL=operator@example.com \
  --from-file=VAULTWARDEN_PASSWORD=password.txt
```

To log in with the API key, add `VAULTWARDEN_CLIENT_ID` and `VAULTWARDEN_CLIENT_SECRET` to that Secret. The
password is still needed to decrypt.

If Vaultwarden's certificate comes from a private authority, the operator needs that authority. Add
`--set vault.ca.configMap=vault-ca` to the installation below:

```sh
kubectl create configmap vault-ca --namespace vaultwarden-operator-system --from-file=ca.crt
```

### 3. Check the download

Image and chart have a signed attestation that says from which commit and by which workflow they were built.
The [GitHub CLI](https://cli.github.com), logged in with any account, checks it:

```sh
VERSION=2.0.0
gh release download "v$VERSION" --repo ezintz/vaultwarden-operator --pattern digests.txt
image=$(sed -n 1p digests.txt) chart=$(sed -n 2p digests.txt)
check() {
  gh attestation verify "oci://$1" --repo ezintz/vaultwarden-operator \
    --signer-workflow ezintz/vaultwarden-operator/.github/workflows/build.yml \
    --source-ref "refs/tags/v$VERSION" --deny-self-hosted-runners
}
check "$image" && check "$chart" && echo "Both are genuine"
```

Go on only if it says so. It shows where they come from, not that the code has no mistakes.

### 4. Install

By digest, because a version in a registry can be moved. The chart names its image by digest too:

```sh
helm install vaultwarden-operator "oci://$chart" --namespace vaultwarden-operator-system \
  --set vault.organizationId="$ORGANIZATION" --set 'scope.namespaces={my-app}' --wait
```

If Vaultwarden runs in the cluster and its pod listens on another port than 443, add that port to
`networkPolicy.egressPorts`. All values are in the [chart's README](charts/vaultwarden-operator/README.md).
`helm template` takes the same arguments and prints the manifests, for GitOps.

### 5. The application

```sh
kubectl apply -f - <<'EOF'
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: database
  namespace: my-app
spec:
  data:
    - key: password          # key in the Secret
      secretName: database   # entry in the collection
      field: password
EOF
kubectl -n my-app wait vws/database --for=jsonpath='{.status.ready}'=true --timeout=2m
```

The Secret `database` now has the password. If the command times out, `kubectl -n my-app describe vws database`
says why. If it shows no status at all, check that the namespace is in `scope.namespaces`.

## How it works

![Sequence diagram: every minute the operator fetches encrypted entries from Vaultwarden. For a VaultwardenSecret it looks only in the collection with the namespace's name, decrypts what is asked for and writes a Kubernetes Secret, which the application reads. If the entries cannot be read, the Secret stays as it is.](pages/how-it-works.svg)

1. The operator authenticates with Vaultwarden once at startup using a single user account (standard Bitwarden auth — **not** the admin token).
2. All Bitwarden decryption happens **client-side inside the operator** using native Rust crypto — no CLI dependency.
3. Users create `VaultwardenSecret` custom resources listing which vault items to pull and what keys to write them under.
4. The controller writes a Kubernetes `Secret` (same name/namespace as the CR) containing the decrypted values, and re-syncs on a configurable interval.

## CRD

```yaml
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: my-app-secrets
  namespace: my-app
spec:
  syncInterval: "5m"        # optional, default 5m
  data:
    - key: DATABASE_PASSWORD   # key in the output Secret
      secretName: "Prod DB"    # vault item name (full name, case-insensitive)
    - key: API_KEY
      secretName: "My API Key"
```

This creates a `Secret` named `my-app-secrets` in `my-app` with `DATABASE_PASSWORD` and `API_KEY` populated from vault.

### Which namespaces may ask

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
  the namespace's resources have [lost their old finalizer](#upgrading-to-200).
- **Several applications in one namespace** are not kept apart: whoever may create a `VaultwardenSecret` there gets
  the whole collection. Give those that need it a namespace of their own.

`scope.mode: ClusterWide` makes the operator work in all namespaces. It may then read and change every Secret in the
cluster.

### One collection per namespace

An installation reads one Vaultwarden organization. A `VaultwardenSecret` in the namespace `my-app`
reads the collection `my-app` of that organization, and nothing else. The name has to match exactly.

- To give an application its secrets, create a collection with the name of its namespace, let the
  operator's account view it, and put the entries in it.
- An entry in several collections can be read by each of those namespaces.
- Entries of other organizations, of the personal vault, and without a collection are never read.
- `secretName` is the full name of the entry (case-insensitive). If two entries of the collection have
  that name, or two collections have the name of the namespace, the sync fails instead of picking one.
  Entries in the trash or the archive don't count.
- `defaultVault` and `vault` are not supported. A sync fails when one of them is set.

Whoever may create a `VaultwardenSecret` in a namespace can read the collection of that namespace, and
whoever may name collections in the organization decides which namespace gets which entries. The
Vaultwarden server tells the operator which entry is in which collection, so it has to be trusted too.

A collection or an entry that can't be read is left out with a warning in the operator's log, so that it
doesn't stop the others.

### Managed Secret

The operator replaces the `Secret`'s data as a whole, so keys you remove from the CR, or add to the
`Secret` by hand, disappear. Labels and annotations set by others are kept; to set your own, see
[Labels, annotations, and type](#labels-annotations-and-type).

If a `Secret` with the same name already exists and doesn't belong to the CR, the sync fails. Set
`spec.adoptExistingSecret: true` to take it over: its data is replaced, and it is deleted along with
the CR. A `Secret` managed by another controller is never taken over.

### Labels, annotations, and type

`spec.target` sets the labels, annotations, and type of the managed `Secret`. For example, ArgoCD only
reads repository credentials from Secrets with a certain label:

```yaml
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: repo-my-app
  namespace: argocd
spec:
  target:
    labels:
      argocd.argoproj.io/secret-type: repository
  data:
    - key: url                 # https://git.example.com/me/my-app.git
      secretName: argocd-my-app
      field: uri
    - key: username
      secretName: argocd-my-app
      field: username
    - key: password            # read-only access token
      secretName: argocd-my-app
      field: password
```

The item's first URI must be the repository URL that the ArgoCD `Application` uses. ArgoCD assumes a Git
repository when the `Secret` has no `type` key.

**`target.labels` and `target.annotations`** are written on every sync. Removing one from the CR removes
it from the `Secret`; labels and annotations added by hand or by other controllers stay. The operator
records the keys it set in the `secrets.vaultwarden.io/applied-metadata` annotation, so leave that one
alone. `app.kubernetes.io/managed-by` belongs to the operator, and a CR that sets it fails. If Kubernetes
rejects a label or annotation, its error is in `status.lastSyncError` and the `Secret` is left unchanged.

**`target.type`** defaults to `Opaque`. The built-in types need certain keys in `spec.data`:

| Type | Required keys |
|---|---|
| `kubernetes.io/dockerconfigjson` | `.dockerconfigjson` |
| `kubernetes.io/dockercfg` | `.dockercfg` |
| `kubernetes.io/tls` | `tls.crt` and `tls.key` |
| `kubernetes.io/ssh-auth` | `ssh-privatekey` |
| `kubernetes.io/basic-auth` | `username` or `password` |

If a key is missing, the sync fails and the `Secret` is left unchanged.
`kubernetes.io/service-account-token` is not supported, because Kubernetes writes the data of those Secrets.

Kubernetes doesn't allow changing a Secret's type, so the operator **deletes and recreates** the `Secret`
when the type changes, and records it in `status.lastRecreation`. The `Secret` is missing for a moment in
between. Labels and annotations set by others are carried over. This also applies to a `Secret` taken over
with `adoptExistingSecret`: without `target.type`, it becomes `Opaque`.

> **Upgrading:** apply the new CRD before or together with the operator (a `helm upgrade` does both; the `helm.sh/resource-policy: keep` annotation only prevents deletion on uninstall). An old CRD schema silently prunes `secretName`, `vault`, `defaultVault`, `field`, `customField`, `adoptExistingSecret`, and `target`.

#### Upgrading to 2.0.0

2.0.0 is the first version of this fork. Existing Secrets stay as they are during the upgrade, also those of a
resource that no longer syncs. Before you upgrade:

- **List the namespaces.** The operator works only in those in `scope.namespaces`, and by default in none; see
  [Which namespaces may ask](#which-namespaces-may-ask). This shows the ones in use:

  ```sh
  kubectl get vws -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"\n"}{end}' | sort -u
  ```

  The original operator holds each resource with a finalizer, which this version removes at the first sync. In a
  namespace you leave out, a resource can't be deleted until you remove it yourself. This refuses if there are
  finalizers of others too:

  ```sh
  kubectl -n "$NAMESPACE" patch vws "$NAME" --type=json -p '[
    {"op": "test", "path": "/metadata/finalizers", "value": ["secrets.vaultwarden.io/finalizer"]},
    {"op": "remove", "path": "/metadata/finalizers"}]'
  ```
- **Check rights you granted yourself.** The upgrade removes the chart's cluster-wide rights. With `rbac.create: false`,
  or with bindings of your own for the operator's service account, those stay until you change them.
- **Move the entries into collections.** A namespace only reads the collection that has its name, in one
  organization. Entries of the personal vault or of another organization are no longer found. The original
  operator finds entries in collections too, so you can do this first.
- **Remove `defaultVault` and `vault`** from the resources right after the upgrade; a resource that sets one
  doesn't sync. `vault.accessPolicy` is gone: the collections decide now.
- **`https://` is required**, unless `vault.allowHttp` is set. A private certificate authority goes into
  `vault.ca.configMap`. Proxy settings in the environment are ignored.
- **The API key belongs in the credentials Secret.** In `extraEnv` it is ignored.
- **The key derivation of the operator's account has to be within the [limits](#notes)**, which include
  Vaultwarden's defaults.
- **The vault is read every minute** instead of every five, and a copy older than five minutes is not used.
- **Monitoring needs `networkPolicy.monitoring`**, or the network policy blocks it.
- **The raw manifests in `config/` are gone**, except for the CRD. Use `helm template`.

The chart has a new address. `--reset-then-reuse-values` keeps your settings; `--reuse-values` would also keep
the original's image. Put your namespaces in place of `my-app,other-app`:

```sh
helm upgrade vaultwarden-operator "oci://$chart" --namespace vaultwarden-operator-system \
  --reset-then-reuse-values --set vault.organizationId="$ORGANIZATION" \
  --set 'scope.namespaces={my-app,other-app}' --wait
```

If you set `image.repository` or `image.tag` yourself, add `--set image.repository=ghcr.io/ezintz/vaultwarden-operator`
and `--set image.tag=null`.

`--wait` shows that the operator runs, not that it can log in. So [force a sync](#force-refresh) of a resource and see
whether it is ready.

Going back to the original 1.x also gives the operator its rights in the whole cluster back, and it works in all
namespaces again. Put `defaultVault` and `vault` back where you removed them. `helm history`
shows the number of the last revision with the chart 1.x:

```sh
helm history vaultwarden-operator --namespace vaultwarden-operator-system
helm rollback vaultwarden-operator "$REVISION" --namespace vaultwarden-operator-system
```

#### Upgrading to 1.0.1

- **Each installation is now one device in Vaultwarden.** Earlier versions logged in as a new device on
  every start, and Vaultwarden sent an email about each one. You get one last email after upgrading. The
  old `vaultwarden-operator` devices of the account are no longer used.

#### Upgrading to 1.0.0

- **The CRD is now `secrets.vaultwarden.io/v1`.** `v1alpha1` is still served, so existing manifests keep
  applying, but it is deprecated and will be removed in a future release. `kubectl` prints a warning
  when you use it. Change `apiVersion` to `secrets.vaultwarden.io/v1` in your manifests and GitOps repos.
- **The `vaultwardenSecret` alias is gone; use `secretName`.** At startup, the operator rewrites
  existing resources that still use it, moving the value to `secretName` (when both are set,
  `secretName` already won and the alias is just removed). Each rewritten resource is logged. If one
  can't be rewritten, the operator exits with an error that names it, and tries again on restart. If you
  then apply a manifest that still uses `vaultwardenSecret`, it is rejected with
  `vaultwardenSecret was removed in 1.0; rename it to secretName`, so update those manifests too.
  Otherwise a GitOps tool keeps failing to sync them.
- **You can't go back to a 0.x release** without its CRD being rejected: the cluster stores resources as `v1`
  from now on.
- **Kubernetes 1.25 or newer is required.** The rejection above relies on CEL validation rules.
- Apply the new CRD before or together with the operator, as for every upgrade (`helm upgrade` does both).

#### Upgrading to 0.5.0

Check your existing resources for these breaking changes. An affected CR goes `Ready=false` with the
reason in `status.lastSyncError`, and its current `Secret` stays as it is.

- **Full item names only.** Partial matches no longer work; use the item's full name.
- **Names must be unique.** Rename duplicates.
- **Other custom fields need `customField`.** An entry without `field` or `customField` still falls back
  from the password to the well-known custom fields and then the notes, but no longer to an arbitrary
  custom field.
- **Items with no usable value fail** instead of syncing an empty string.
- **Existing Secrets aren't overwritten** unless the CR owns them or sets `adoptExistingSecret`.
- **Extra keys are removed** from managed Secrets, including ones added by hand.
- **Trashed items are ignored.** Restore the item if a CR still needs it.

### Vault cache refresh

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

### Outages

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

### Change the operator's password

Change it in Vaultwarden, then in the operator's credentials Secret. No restart is needed: Kubernetes
passes the new Secret on within about a minute, and the operator reads it for the next login. Until it has
logged in, the operator uses its last copy of the vault. Syncs only fail if that gets older than
`VAULT_CACHE_MAX_AGE` before then, and existing Secrets stay either way. One line break at the end of a value is ignored. The same goes for the API key. A new address,
email or certificate authority needs a restart.

After a refused login the operator offers the same password again only after 1, 2, 4, 8 and then every 10
minutes, also at startup. A changed one is tried at the next refresh. A restart tries at once.
If Vaultwarden or a proxy before it turns logins away (429 or 403), the operator waits a minute.

### Force refresh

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

### Choosing which value to read

Each entry reads one value from its item. This lets one item hold a whole set of related values,
such as S3 credentials:

```yaml
data:
  - key: AWS_ACCESS_KEY_ID
    secretName: rustfs-k8up
    field: username
  - key: AWS_SECRET_ACCESS_KEY
    secretName: rustfs-k8up
    field: password
  - key: S3_ENDPOINT
    secretName: rustfs-k8up
    field: uri
  - key: S3_BUCKET
    secretName: rustfs-k8up
    customField: bucket
```

| Setting | Reads |
|---|---|
| `field: password` | Login password |
| `field: username` | Login username |
| `field: uri` | The item's first URI |
| `field: notes` | Notes, including line breaks |
| `customField: <name>` | The custom field with exactly that name (case-sensitive) |

`field` and `customField` can't be combined. Neither falls back to another value: if the selected one
is missing or empty, the sync **fails** (Ready=False, `status.lastSyncError` explains) and the managed
`Secret` is left unchanged. Duplicate custom field names and Bitwarden's "linked" fields also fail.

With neither set, the entry uses the first of these that isn't empty:

1. The login password
2. A custom field named `value`, `secret`, `api_key`, `apikey`, or `token`
3. The notes

If none of them has a value, the sync fails. Any other custom field needs `customField`.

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

## Migrate from External Secrets

For applications that get their Secrets from Vaultwarden through
[External Secrets Operator](https://external-secrets.io).
Both can run side by side,
with the same account and organization, so you can move one application at a time. The Secret stays in place all
the while, so running pods don't notice.

The collection needs the name of the application's namespace, and the namespace has to be in
[`scope.namespaces`](#which-namespaces-may-ask). The parts of an `ExternalSecret` become:

| `ExternalSecret` | `VaultwardenSecret` |
|---|---|
| `metadata.name` or `target.name` | `metadata.name`: the Secret always has the name of the resource |
| `data[].secretKey` | `data[].key` |
| `remoteRef.key`, the entry | `data[].secretName` |
| `remoteRef.property`: `username`, `password` or `notes` | `data[].field` |
| `remoteRef.property`: a custom field | `data[].customField` |
| `refreshInterval` | `syncInterval` |

`target.template` and `dataFrom` have no counterpart.

**1. Write the new resource** to `database.yaml`, with `adoptExistingSecret`, because the Secret exists already. It
needs every key that the Secret has now, and the same type, which `kubectl -n my-app get secret database` shows:
another type cannot be set on a Secret, so the operator would delete and recreate it.

```yaml
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: database
  namespace: my-app
spec:
  adoptExistingSecret: true
  target:
    type: Opaque
  data:
    - key: password
      secretName: database
      field: password
```

**2. Check that it can be read.** A copy under another name makes a Secret of its own, and changes nothing else:

```sh
sed -e 's/^  name: database$/  name: database-migration-check/' \
    -e 's/adoptExistingSecret: true/adoptExistingSecret: false/' database.yaml | kubectl create -f - &&
  kubectl -n my-app wait vws/database-migration-check --for=jsonpath='{.status.ready}'=true --timeout=2m &&
  old=$(kubectl -n my-app get secret database -o jsonpath='{.type} {.data}') &&
  new=$(kubectl -n my-app get secret database-migration-check -o jsonpath='{.type} {.data}') &&
  [ "$old" = "$new" ] && echo "Same type and data"
```

Go on only if it says so: the operator replaces everything in the Secret. If the copy was created, remove it:

```sh
kubectl -n my-app delete vws database-migration-check
```

**3. Hand the Secret over.** `--cascade=orphan` is what keeps it: without it, Kubernetes deletes the Secret
together with the `ExternalSecret`. If a GitOps tool manages the `ExternalSecret`, stop its sync first, because
it would delete without that option or put the resource back:

```sh
kubectl -n my-app get externalsecret database -o yaml |
  grep -vE '^  (resourceVersion|uid):' > externalsecret-backup.yaml &&
  kubectl -n my-app delete externalsecret database --cascade=orphan &&
  kubectl apply -f database.yaml &&
  kubectl -n my-app wait vws/database --for=jsonpath='{.status.ready}'=true --timeout=2m
```

**Going back** works the same way:

```sh
kubectl -n my-app delete vws database --cascade=orphan &&
  kubectl apply -f externalsecret-backup.yaml &&
  kubectl -n my-app wait externalsecret/database --for=condition=Ready --timeout=2m
```

Remove External Secrets Operator only when no `ExternalSecret` is left.

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `VAULTWARDEN_URL` | ✅ | Base URL of your Vaultwarden instance, with `https://` |
| `VAULTWARDEN_ALLOW_HTTP` | ❌ | `true` allows an address with `http://`. Everyone between the operator and Vaultwarden can then read the login and change the answers |
| `VAULTWARDEN_CA_FILE` | ❌ | File with the certificate authority (PEM) of your Vaultwarden. Then no other authority is trusted |
| `VAULTWARDEN_ORGANIZATION_ID` | ✅ | ID of the organization to read (see [One collection per namespace](#one-collection-per-namespace)) |
| `WATCH_NAMESPACES` | ✅ | Namespaces to work in, separated by commas, or `*` for all. The chart sets it from `scope`, together with the rights |
| `VAULTWARDEN_EMAIL` | ✅ | Login email |
| `VAULTWARDEN_CREDENTIALS_DIR` | ❌ | Directory with the next three as files, read again for every login. The chart uses it. Without it, they are environment variables, and a change needs a restart |
| `VAULTWARDEN_PASSWORD` | ✅ | Login password |
| `VAULTWARDEN_CLIENT_ID` | ❌ | API key client ID (bypasses 2FA) |
| `VAULTWARDEN_CLIENT_SECRET` | ❌ | API key client secret (bypasses 2FA) |
| `RUST_LOG` | ❌ | Log level (default: `info`) |

## Development

[mise](https://mise.jdx.dev), active in your shell, provides the tools after `mise install`. The image
needs Docker.

```sh
just test
just lint
just vuln           # known vulnerabilities in the dependencies
just chart
just image vwo:test   # a second argument, such as linux/amd64, builds for another processor
just scan vwo:test    # known vulnerabilities in that image

# After a change to the resource
cargo run --bin crdgen > config/crd/vaultwardensecret.yaml

# The whole path, on a throwaway kind cluster with a real Vaultwarden. Also needs kubectl, Node.js,
# Python, OpenSSL and Go.
scripts/e2e-test.sh
```

[How to release](docs/release.md)

## Architecture

```
src/
  main.rs          Startup: env config, vault init, spawn tasks, run controller
  crd.rs           VaultwardenSecret CRD types (kube-derive + schemars)
  controller.rs    Reconciler: vault fetch, Secret ownership + write, status
  health.rs        /healthz, /readyz, and /metrics HTTP server on :8081
  leader.rs        Leader election with a Lease
  metrics.rs       Prometheus metrics
  migrate.rs       Startup migration of pre-1.0 resources
  scope.rs         The namespaces to work in
  vault/
    mod.rs         VaultClient: shared session, cached vault, fetch_secrets()
    collections.rs What a namespace may read: the entries of its collection, kept encrypted
    server.rs      Connection to Vaultwarden: TLS, limits, errors
    login.rs       The operator's credentials, and pauses after a refused login
    auth.rs        Prelogin, password/API-key grants, token refresh
    crypto.rs      Bitwarden CipherString, AES-CBC+HMAC, PBKDF2/Argon2id, HKDF, RSA
    sync.rs        /api/sync model, decrypting an item, extract_value
  crdgen.rs        Binary: prints CRD YAML to stdout
```

## Notes

- **Leader election** — you can run several replicas for high availability. One is active; the others take over if it goes away.
- **All-or-nothing fetch** — if any vault item listed in a CR is not found, the entire sync fails and no partial Secret is written.
- **Vault cache** — refreshed in the background every minute. Reconciles read from this cache (no per-reconcile HTTP sync). Its entries stay encrypted; a sync decrypts only those of its namespace's collection. The key is in memory too, so this limits what a bug can mix up, not what someone who can read the operator's memory gets.
- **Connection to Vaultwarden** — its certificate is checked against the CA certificates in the image, or only against yours (`VAULTWARDEN_CA_FILE`). Redirects are not followed, and proxy settings in the environment are ignored.
- **Limits** — a vault may have 48 MiB, as sent by Vaultwarden, and one entry 4 MiB. A larger vault is not read; a larger entry is left out, and the log names its ID. An account may see 50,000 entries, in all its organizations. Its key derivation may be PBKDF2 with 5,000 to 2,000,000 iterations, or Argon2id with 2 to 10 iterations, 15 to 128 MiB and a parallelism of 1 to 16. Ten resources are synced at a time, and one of them decrypts. `syncInterval` is at most a year (`8760h`).
- **Many resources** — the operator keeps every `VaultwardenSecret` in memory, so a namespace that may create any number of them can exhaust it. Where you don't trust one that far, a `ResourceQuota` with `count/vaultwardensecrets.secrets.vaultwarden.io` limits them.
- **Logs** — neither the log nor the status of a resource repeats what Vaultwarden answered, except for the IDs of entries and collections, and the names in a certificate that does not fit.
- The operator does **not** expose vault data over HTTP — the server on `:8081` has only `/healthz`, `/readyz`, and `/metrics`.

## License

[MIT](LICENSE)
