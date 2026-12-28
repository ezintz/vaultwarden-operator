# vaultwarden-operator

A Kubernetes operator that writes entries of [Vaultwarden](https://github.com/dani-garcia/vaultwarden)
into native Kubernetes `Secret` objects. Each namespace gets the entries of its own collection and
nothing else.

A fork of [jordanruthe/vaultwarden-operator](https://github.com/jordanruthe/vaultwarden-operator), written in
Rust with [kube-rs](https://github.com/kube-rs/kube). It keeps the resource `VaultwardenSecret` and adds that
isolation, a strict handling of outages, and limits for what a server can do to the operator. Coming from the
original, read [Upgrading to 2.0.0](docs/migration.md#upgrading-to-200). Not an official project of Vaultwarden or Bitwarden.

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
VERSION=2.0.0-rc.2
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

If Vaultwarden can't be reached or refuses the login, the operator goes on with its encrypted copy, by default until
that is five minutes old. After that syncs fail, and existing Secrets stay as they are. When its account loses access to the
organization, a collection or an entry, the syncs that need it fail after the next refresh, and Secrets stay too. See
[Outages](docs/administration.md#outages).

## Which namespaces may ask

An administrator registers a namespace before its applications can ask for anything, like a project in Argo CD:
the namespace goes into `scope.namespaces` of the chart, and the operator's account can view a collection with
its name.

- By default the list is empty. With the chart's own rights (`rbac.create`) and without
  `scope.mode: ClusterWide`, Kubernetes enforces it: the operator can't read Secrets in any other namespace.
- Whoever may create a `VaultwardenSecret` in a listed namespace can read its whole collection. Applications that
  must not see each other's entries need namespaces of their own.
- Whoever takes over the operator can read and change the Secrets in the listed namespaces, act as the service
  accounts there, and read every collection its account can view. So don't list `kube-system`, the operator's own
  namespace, or another one whose service accounts may change the whole cluster.
- Whoever may name collections in the organization decides which namespace gets which entries. The Vaultwarden
  server tells the operator which entry is in which collection, so it has to be trusted too.

`scope.mode: ClusterWide` lifts the list: the operator may then read and change every Secret in the cluster.
[Run the operator](docs/administration.md#which-namespaces-may-ask) says how to add and remove namespaces.

## Documentation

- [Use entries in an application](docs/usage.md): all fields of a `VaultwardenSecret`, choosing a value, labels and types
- [Run the operator](docs/administration.md): namespaces, outages, changing the password, monitoring, settings, limits
- [Upgrade or migrate](docs/migration.md): from the original operator, or from External Secrets
- [Work on the operator](docs/development.md): build, test, architecture, releases
- [Values of the chart](charts/vaultwarden-operator/README.md)

### Monitoring

Metrics and alerts are in [Monitoring](docs/administration.md#monitoring).

### Upgrading to 2.0.0

Coming from the original operator, read [this first](docs/migration.md#upgrading-to-200): the upgrade needs a list of
namespaces, and one collection for each.

### Upgrading to 1.0.0

See [the changes in 1.0.0](docs/migration.md#upgrading-to-100).

### Upgrading to 0.5.0

See [the changes in 0.5.0](docs/migration.md#upgrading-to-050).

## License

[MIT](LICENSE)
