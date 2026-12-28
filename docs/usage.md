# Use entries in an application

For whoever writes a `VaultwardenSecret`. An administrator has to [register the namespace](administration.md#which-namespaces-may-ask) first.

## CRD

```yaml
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: my-app-secrets
  namespace: my-app
spec:
  syncInterval: "5m"        # optional, default 5m, at most 8760h
  data:
    - key: DATABASE_PASSWORD   # key in the output Secret
      secretName: "Prod DB"    # vault item name (full name, case-insensitive)
    - key: API_KEY
      secretName: "My API Key"
```

This creates a `Secret` named `my-app-secrets` in `my-app` with `DATABASE_PASSWORD` and `API_KEY` populated from vault.
If any vault item listed in a CR is not found, the entire sync fails and no partial Secret is written.

To sync at once instead of at the next interval, [force a refresh](administration.md#force-refresh).

## Choosing which value to read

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

## One collection per namespace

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

## Managed Secret

The operator replaces the `Secret`'s data as a whole, so keys you remove from the CR, or add to the
`Secret` by hand, disappear. Labels and annotations set by others are kept; to set your own, see
[Labels, annotations, and type](#labels-annotations-and-type).

If a `Secret` with the same name already exists and doesn't belong to the CR, the sync fails. Set
`spec.adoptExistingSecret: true` to take it over: its data is replaced, and it is deleted along with
the CR. A `Secret` managed by another controller is never taken over.

## Labels, annotations, and type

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
