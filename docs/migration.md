# Upgrade or migrate

From an older version, from the original operator, or from External Secrets.

> **Upgrading:** apply the new CRD before or together with the operator (a `helm upgrade` does both; the `helm.sh/resource-policy: keep` annotation only prevents deletion on uninstall). An old CRD schema silently prunes `secretName`, `vault`, `defaultVault`, `field`, `customField`, `adoptExistingSecret`, and `target`.

## Upgrading to 2.0.0

2.0.0 is the first version of this fork. Existing Secrets stay as they are during the upgrade, also those of a
resource that no longer syncs. Before you upgrade:

- **List the namespaces.** The operator works only in those in `scope.namespaces`, and by default in none; see
  [Which namespaces may ask](administration.md#which-namespaces-may-ask). This shows the ones in use:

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
- **The key derivation of the operator's account has to be within the [limits](administration.md#limits)**, which include
  Vaultwarden's defaults.
- **The vault is read every minute** instead of every five, and a copy older than five minutes is not used.
- **Monitoring needs `networkPolicy.monitoring`**, or the network policy blocks it.
- **The raw manifests in `config/` are gone**, except for the CRD. Use `helm template`.

The chart has a new address. Set `ORGANIZATION` to the ID of your organization, and [check the download](../README.md#3-check-the-download),
which sets `$chart`. The namespace and the credentials Secret are those of your installation. `--reset-then-reuse-values` keeps your settings; `--reuse-values` would also keep
the original's image. Put your namespaces in place of `my-app,other-app`:

```sh
helm upgrade vaultwarden-operator "oci://$chart" --namespace vaultwarden-operator-system \
  --reset-then-reuse-values --set vault.organizationId="$ORGANIZATION" \
  --set 'scope.namespaces={my-app,other-app}' --wait
```

If you set `image.repository` or `image.tag` yourself, add `--set image.repository=ghcr.io/ezintz/vaultwarden-operator`
and `--set image.tag=null`.

`--wait` shows that the operator runs, not that it can log in. So [force a sync](administration.md#force-refresh) of a resource and see
whether it is ready.

Going back to the original 1.x also gives the operator its rights in the whole cluster back, and it works in all
namespaces again. Put `defaultVault` and `vault` back where you removed them. `helm history`
shows the number of the last revision with the chart 1.x:

```sh
helm history vaultwarden-operator --namespace vaultwarden-operator-system
helm rollback vaultwarden-operator "$REVISION" --namespace vaultwarden-operator-system
```

## Upgrading to 1.0.1

- **Each installation is now one device in Vaultwarden.** Earlier versions logged in as a new device on
  every start, and Vaultwarden sent an email about each one. You get one last email after upgrading. The
  old `vaultwarden-operator` devices of the account are no longer used.

## Upgrading to 1.0.0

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

## Upgrading to 0.5.0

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

## Migrate from External Secrets

For applications that get their Secrets from Vaultwarden through
[External Secrets Operator](https://external-secrets.io).
Both can run side by side,
with the same account and organization, so you can move one application at a time. The Secret stays in place all
the while, so running pods don't notice.

The collection needs the name of the application's namespace, and the namespace has to be in
[`scope.namespaces`](administration.md#which-namespaces-may-ask). The parts of an `ExternalSecret` become:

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
