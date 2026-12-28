# Work on the operator

How to build and test it, and where things are.

## Development

[mise](https://mise.jdx.dev), active in your shell, provides the tools after `mise install`. The image
needs Docker. Run these from the root of the repository:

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

[How to release](release.md)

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
