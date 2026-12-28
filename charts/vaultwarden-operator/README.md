# vaultwarden-operator Helm Chart

A Kubernetes operator that syncs secrets from a [Vaultwarden](https://github.com/dani-garcia/vaultwarden)
(self-hosted Bitwarden) instance into native Kubernetes `Secret` objects using client-side
Bitwarden crypto.

## Installing

### 1. Create the credentials Secret

The operator reads Vaultwarden credentials from a pre-existing Kubernetes Secret.
Create it before installing the chart:

```sh
kubectl create namespace vaultwarden-operator-system

kubectl create secret generic vaultwarden-operator-credentials \
  --namespace vaultwarden-operator-system \
  --from-literal=VAULTWARDEN_URL=https://vault.example.com \
  --from-literal=VAULTWARDEN_EMAIL=operator@example.com \
  --from-literal=VAULTWARDEN_PASSWORD=supersecret
```

For API-key auth (bypasses 2FA), also add `VAULTWARDEN_CLIENT_ID` and
`VAULTWARDEN_CLIENT_SECRET` to the same Secret. They are used when both
are present, and the operator logs
`using API-key (client_credentials) grant` at startup when they are present.

### 2. Install the chart

[Check the download](https://github.com/ezintz/vaultwarden-operator#3-check-the-download) first. That also sets `$chart`,
which names the chart by digest: a version in a registry can be moved.

```sh
helm install vaultwarden-operator "oci://$chart" \
  --namespace vaultwarden-operator-system \
  --create-namespace \
  --set vault.organizationId=00000000-0000-0000-0000-000000000000 \
  --set 'scope.namespaces={my-app,other-app}'
```

Both values are yours to fill in. Only applications in the listed namespaces get secrets, and the operator has no
rights in any other; see [Which namespaces may ask](https://github.com/ezintz/vaultwarden-operator/blob/main/docs/administration.md#which-namespaces-may-ask).

## Upgrading

From the original operator (1.x), follow [Upgrading to 2.0.0](https://github.com/ezintz/vaultwarden-operator/blob/main/docs/migration.md#upgrading-to-200)
instead: this command alone fails there.

```sh
helm upgrade vaultwarden-operator "oci://$chart" \
  --namespace vaultwarden-operator-system
```

The CRD is templated and gated by `installCRDs` (default `true`), so Helm will upgrade
it alongside the chart. The CRD is annotated with `helm.sh/resource-policy: keep` to
prevent accidental deletion of user resources on `helm uninstall`.

Some versions have breaking changes. Read the notes for each one you upgrade past:

- [Upgrading to 2.0.0](https://github.com/ezintz/vaultwarden-operator/blob/main/docs/migration.md#upgrading-to-200), the first version of this fork:
  a list of namespaces, one collection for each, `https://` required, and more
- [Upgrading to 1.0.0](https://github.com/ezintz/vaultwarden-operator/blob/main/docs/migration.md#upgrading-to-100):
  the `vaultwardenSecret` alias is rejected, `v1alpha1` is deprecated, and Kubernetes 1.25 is required
- [Upgrading to 0.5.0](https://github.com/ezintz/vaultwarden-operator/blob/main/docs/migration.md#upgrading-to-050)

## Metrics

The operator serves Prometheus metrics on `/metrics` of the health port. To have Prometheus, here in
the namespace `monitoring`, find the pods by annotation and reach them:

```yaml
networkPolicy:
  monitoring:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}
podAnnotations:
  prometheus.io/scrape: "true"
  prometheus.io/port: "8081"
```

See [Monitoring](https://github.com/ezintz/vaultwarden-operator/blob/main/docs/administration.md#monitoring) for the metrics
and alerts.

## Uninstalling

```sh
helm uninstall vaultwarden-operator --namespace vaultwarden-operator-system
```

**Note:** The CRD is retained after uninstall (resource-policy: keep). To remove it:

```sh
kubectl delete crd vaultwardensecrets.secrets.vaultwarden.io
```

## Values

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `installCRDs` | bool | `true` | Install the VaultwardenSecret CRD |
| `image.repository` | string | `ghcr.io/ezintz/vaultwarden-operator` | Container image repository |
| `image.tag` | string | `""` | Image tag (defaults to chart appVersion) |
| `image.digest` | string | `""` | Image digest; wins over the tag. A released chart has that of its image |
| `image.pullPolicy` | string | `IfNotPresent` | Image pull policy |
| `imagePullSecrets` | list | `[]` | Image pull secrets |
| `replicaCount` | int | `1` | Number of replicas. Leader election is enabled so `>1` is safe for HA. |
| `nameOverride` | string | `""` | Override for chart name |
| `fullnameOverride` | string | `""` | Override for full resource name |
| `serviceAccount.create` | bool | `true` | Create a ServiceAccount |
| `serviceAccount.name` | string | `""` | ServiceAccount name (generated if empty) |
| `serviceAccount.annotations` | object | `{}` | ServiceAccount annotations |
| `rbac.create` | bool | `true` | Create the operator's rights: those of `scope`, and the Lease for its leader election |
| `scope.mode` | string | `Namespaced` | `Namespaced`: only `scope.namespaces`. `ClusterWide`: all, with the right to read and change every Secret in the cluster |
| `scope.namespaces` | list | `[]` | Namespaces whose `VaultwardenSecret`s are synced. Each has to exist |
| `credentials.existingSecret` | string | `vaultwarden-operator-credentials` | Name of the pre-existing credentials Secret |
| `vault.organizationId` | string | `""` | **Required.** ID of the Vaultwarden organization to read. A namespace gets only the collection that has its name |
| `vault.ca.configMap` | string | `""` | ConfigMap with the certificate authority (PEM) of your Vaultwarden, if it isn't a public one |
| `vault.ca.key` | string | `ca.crt` | Key in that ConfigMap |
| `vault.allowHttp` | bool | `false` | Allow a `VAULTWARDEN_URL` with `http://`. The login then travels unencrypted |
| `vault.cacheRefreshInterval` | string | `""` | Background vault re-sync interval (operator default `1m`) |
| `vault.cacheMaxAge` | string | `""` | Age from which on the operator's copy of the vault is no longer used (operator default `5m`) |
| `vault.minRefreshInterval` | string | `""` | Cooldown between on-demand re-syncs (operator default `30s`) |
| `env.RUST_LOG` | string | `info` | Log level |
| `extraEnv` | list | `[]` | Additional env vars (raw envVar objects) |
| `podSecurityContext` | object | hardened (uid/gid 65532, seccomp) | Pod security context |
| `securityContext` | object | hardened (no privilege escalation, read-only FS) | Container security context |
| `resources.requests.cpu` | string | `50m` | CPU request |
| `resources.requests.memory` | string | `64Mi` | Memory request |
| `resources.limits.cpu` | string | `200m` | CPU limit |
| `resources.limits.memory` | string | `512Mi` | Memory limit. A large vault, a login and a large entry need it when they come together |
| `healthPort` | int | `8081` | Port of the health and metrics server |
| `livenessProbe.initialDelaySeconds` | int | `15` | Liveness probe initial delay |
| `livenessProbe.periodSeconds` | int | `20` | Liveness probe period |
| `readinessProbe.initialDelaySeconds` | int | `5` | Readiness probe initial delay |
| `readinessProbe.periodSeconds` | int | `10` | Readiness probe period |
| `networkPolicy.enabled` | bool | `true` | Enable NetworkPolicy |
| `networkPolicy.monitoring` | list | `[]` | Who may read the metrics: NetworkPolicy peers; empty means nobody |
| `networkPolicy.ingressPorts` | list | `[]` | Ports open to them; empty means `healthPort` |
| `networkPolicy.egressPorts` | list | 53/UDP, 53/TCP, 443/TCP, 6443/TCP | Allowed egress ports |
| `nodeSelector` | object | `{}` | Node selector |
| `tolerations` | list | `[]` | Tolerations |
| `affinity` | object | `{}` | Affinity rules |
| `podAnnotations` | object | `{}` | Pod annotations |
| `podLabels` | object | `{}` | Pod labels |
| `terminationGracePeriodSeconds` | int | `10` | Pod termination grace period |

## CRD sync note

`templates/crd.yaml` is a vendored copy of `config/crd/vaultwardensecret.yaml`, which
is generated by:

```sh
cargo run --bin crdgen > config/crd/vaultwardensecret.yaml
```

When the CRD schema changes, regenerate that file and copy it into `templates/crd.yaml`
(keep both in sync).
