#!/usr/bin/env bash
# End-to-end test: builds the operator image, spins up an ephemeral kind
# cluster with a throwaway Vaultwarden, deploys the real Helm chart in HA
# (replicaCount=2), and verifies:
#   1. the happy path (reconcile produces the expected Secret) using
#      password auth (VAULTWARDEN_EMAIL/PASSWORD), covering `secretName` plus
#      `field: username` / `field: password` selection from one item
#   1a. the 1.0 upgrade: CRs created under the v0.6.0 CRD with the removed
#      `vaultwardenSecret` alias are migrated to `secretName` at startup and
#      sync; the deprecated v1alpha1 API still serves plain CRs (with a
#      deprecation warning) and rejects new writes that use the alias
#   2. isolation: a namespace gets the entries of the collection that has its name; those of
#      another collection or of the personal vault, two entries or collections of one name,
#      a missing collection, `defaultVault` and `vault` fail the sync and write no Secret
#   3. status.lastSyncError actually clears once a previously-failing CR
#      starts succeeding, rather than sticking around forever (regression
#      test for a JSON-merge-patch bug)
#   4. refresh-on-miss: a CR referencing a not-yet-existing vault item fails,
#      then becomes ready shortly after the item is created -- long
#      before its next regular sync
#   5. force-sync: annotating a CR with secrets.vaultwarden.io/force-sync makes
#      a rotated vault value land in seconds (bypassing the vault cache), and
#      the operator removes the annotation so the same command is repeatable
#   6. leader failover (killing the leader hands off within the lease TTL and
#      reconciliation resumes under the new leader)
#   7. API-key auth: fetches a personal API key for the test account and
#      restarts the operator with VAULTWARDEN_CLIENT_ID/CLIENT_SECRET wired
#      in (the chart picks them up from the credentials Secret), confirming it still
#      authenticates and reconciles
#   8. the RBAC-gap failure mode: if the rights on `leases` are missing,
#      every pod passes health probes but never reconciles (silent stall) --
#      this documents the symptom to watch for if RBAC lags the image during
#      a real rollout.
#
#   9. value sources (`notes`, `uri`, `customField`), full-name matching, removal of
#      keys dropped from the CR, and refusing/adopting a pre-existing Secret
#  10. `spec.target`: an ArgoCD repository credential, adding/editing/removing labels
#      and annotations while hand-added ones survive, rejected labels, recreating the
#      Secret on a type change, and applying the target to an adopted Secret
#  11. failures: with Vaultwarden gone, the membership revoked or the password refused, syncs
#      fail but the Secrets stay as they are, and all recovers without a restart
#  12. monitoring: /metrics on the leader and a standby, and Events for a sync that
#      fails and recovers
#  13. the NetworkPolicy: everything above runs with it enabled, and a port it doesn't list is blocked
#  14. V2 encryption: a second account, created on the new Vaultwarden, is used for
#      password and API-key login and for syncing
#  15. listed namespaces: Kubernetes refuses the operator all others, adding one starts its
#      syncs, and removing one keeps its Secrets and lets its resources be deleted
#
# Nothing here touches any real/production cluster or Vaultwarden instance;
# everything is created in and torn down with a dedicated kind cluster.
#
# Usage: scripts/e2e-test.sh [--keep] [--skip-cargo] [--skip-rbac-negative] [--skip-api-key]
#   --keep               Don't delete the kind cluster / helm release on exit (debugging).
#   --skip-cargo         Skip `cargo fmt/clippy/test` (assume already run).
#   --skip-rbac-negative Skip the negative RBAC test (step 4 above).
#   --skip-api-key       Skip the API-key auth test (step 3 above).
#
# Requires: docker, kubectl, helm, node/npm, python3, openssl, go (to install kind).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
E2E_DIR="$ROOT_DIR/scripts/e2e"
CLUSTER_NAME="vwo-e2e"
IMAGE_TAG="vaultwarden-operator:e2e"
TEST_EMAIL="test@example.com"
TEST_NAME="Test User"
TEST_PASSWORD="CorrectHorseBatteryStaple1!"
# Created on VAULTWARDEN_NEW, so it uses V2 encryption. Same password.
V2_EMAIL="v2@example.com"
ORG_NAME="Kubernetes Secrets"
# The account is created on the older version and the server then upgraded, as existing
# installations do. It keeps the previous encryption; see V2_EMAIL for the new one.
VAULTWARDEN_OLD="vaultwarden/server:1.37.5"
VAULTWARDEN_NEW="vaultwarden/server:1.38.0"

# Dynamically allocated (not hardcoded) so this doesn't collide with an
# unrelated service already bound to a fixed port on a shared dev machine --
# a fixed 8443 once silently lost a bind race to an unrelated kind cluster's
# published port, and the readiness check below happily "passed"
# against that other service instead of ours, producing baffling connection
# errors much later in the browser-driven registration step.
free_port() {
  python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'
}
VW_PORT="$(free_port)"

KEEP=false
SKIP_CARGO=false
SKIP_RBAC_NEGATIVE=false
SKIP_API_KEY=false
for arg in "$@"; do
  case "$arg" in
    --keep) KEEP=true ;;
    --skip-cargo) SKIP_CARGO=true ;;
    --skip-rbac-negative) SKIP_RBAC_NEGATIVE=true ;;
    --skip-api-key) SKIP_API_KEY=true ;;
    *) echo "unknown argument: $arg" >&2; exit 1 ;;
  esac
done

WORKDIR="$(mktemp -d)"
# Keep the kubectl context and the Bitwarden CLI login of whoever runs this untouched.
export KUBECONFIG="$WORKDIR/kubeconfig"
export BITWARDENCLI_APPDATA_DIR="$WORKDIR/bw"
mkdir -p "$BITWARDENCLI_APPDATA_DIR"
export NODE_EXTRA_CA_CERTS="$WORKDIR/ca.crt"
PORT_FORWARD_PID=""

log()  { printf '\n\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mWARN:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31mFATAL:\033[0m %s\n' "$*" >&2; exit 1; }

cleanup() {
  local status=$?
  set +e
  if [ "$status" -ne 0 ] && [ -s "$KUBECONFIG" ]; then
    log "Failed; state of the operator:"
    kubectl get pods -A
    kubectl get vaultwardensecrets -A -o wide
    kubectl -n vwo logs -l app.kubernetes.io/instance=vwo --prefix --tail=60
    kubectl -n vwo logs -l app.kubernetes.io/instance=vwo --prefix --tail=30 --previous 2>/dev/null
  fi
  [ -n "$PORT_FORWARD_PID" ] && kill "$PORT_FORWARD_PID" 2>/dev/null
  if [ "$KEEP" = false ]; then
    log "Tearing down kind cluster '$CLUSTER_NAME'"
    "$KIND" delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1
  else
    warn "Leaving kind cluster '$CLUSTER_NAME' running (--keep). Delete with: kind delete cluster --name $CLUSTER_NAME"
  fi
  if [ "$KEEP" = false ]; then
    rm -rf "$WORKDIR"
  else
    warn "Reach the cluster with: export KUBECONFIG=$KUBECONFIG (delete $WORKDIR when done)"
  fi
  exit "$status"
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# Step: prerequisites
# ---------------------------------------------------------------------------
step_prereqs() {
  log "Checking prerequisites"
  for bin in docker kubectl helm node npm python3 openssl; do
    command -v "$bin" >/dev/null 2>&1 || die "'$bin' is required but not found on PATH"
  done
  docker info >/dev/null 2>&1 || die "docker is not usable (daemon not running / no permission)"

  if command -v kind >/dev/null 2>&1; then
    KIND="kind"
  elif [ -x "$(go env GOPATH 2>/dev/null)/bin/kind" ]; then
    KIND="$(go env GOPATH)/bin/kind"
  else
    command -v go >/dev/null 2>&1 || die "'kind' not found and 'go' unavailable to install it"
    log "Installing kind via 'go install' (session-local, not added to shell profile)"
    go install sigs.k8s.io/kind@v0.27.0
    KIND="$(go env GOPATH)/bin/kind"
  fi

  log "Installing e2e Node helper dependencies"
  (cd "$E2E_DIR" && npm install --no-audit --no-fund >/dev/null)
  # Includes the Bitwarden CLI: Vaultwarden rejects versions that are too old, such as a
  # globally installed one may be.
  export PATH="$E2E_DIR/node_modules/.bin:$PATH"
  (cd "$E2E_DIR" && npx --yes playwright install chromium >/dev/null)
}

# ---------------------------------------------------------------------------
# Step: offline checks (mirrors CI)
# ---------------------------------------------------------------------------
step_cargo_checks() {
  [ "$SKIP_CARGO" = true ] && { warn "Skipping cargo fmt/clippy/test (--skip-cargo)"; return; }
  log "cargo fmt --check"
  (cd "$ROOT_DIR" && cargo fmt --all --check)
  log "cargo clippy"
  (cd "$ROOT_DIR" && cargo clippy --all-targets --all-features -- -D warnings)
  log "cargo test"
  (cd "$ROOT_DIR" && cargo test --all-features)
}

# ---------------------------------------------------------------------------
# Step: ephemeral cluster + image
# ---------------------------------------------------------------------------
step_cluster_and_image() {
  log "Creating kind cluster '$CLUSTER_NAME'"
  "$KIND" create cluster --name "$CLUSTER_NAME"

  log "Building operator image ($IMAGE_TAG)"
  docker build -t "$IMAGE_TAG" "$ROOT_DIR"

  log "Loading image into kind"
  "$KIND" load docker-image "$IMAGE_TAG" --name "$CLUSTER_NAME"
}

# Forwards VW_PORT to the current Vaultwarden pod, replacing an earlier forward.
port_forward_vaultwarden() {
  log "Port-forwarding Vaultwarden locally"
  if [ -n "$PORT_FORWARD_PID" ]; then
    kill "$PORT_FORWARD_PID" 2>/dev/null || true
    wait "$PORT_FORWARD_PID" 2>/dev/null || true
  fi
  kubectl -n vw port-forward svc/vaultwarden "${VW_PORT}:443" >"$WORKDIR/port-forward.log" 2>&1 &
  PORT_FORWARD_PID=$!
  local vw_ready=false
  for _ in $(seq 1 45); do
    curl -sf --cacert "$WORKDIR/ca.crt" "https://127.0.0.1:${VW_PORT}/" >/dev/null 2>&1 && { vw_ready=true; break; }
    kill -0 "$PORT_FORWARD_PID" 2>/dev/null || die "port-forward to vaultwarden died; log:
$(cat "$WORKDIR/port-forward.log")"
    sleep 1
  done
  [ "$vw_ready" = true ] || die "vaultwarden not reachable via port-forward after 45s; log:
$(cat "$WORKDIR/port-forward.log")"
}

# ---------------------------------------------------------------------------
# Step: throwaway Vaultwarden + seed a test item
# ---------------------------------------------------------------------------
step_vaultwarden() {
  log "Deploying throwaway Vaultwarden (namespace vw)"
  openssl req -x509 -newkey rsa:2048 -keyout "$WORKDIR/ca.key" -out "$WORKDIR/ca.crt" -days 2 -nodes \
    -subj "/CN=e2e CA" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -keyout "$WORKDIR/tls.key" -out "$WORKDIR/tls.csr" -nodes \
    -subj "/CN=vaultwarden" >/dev/null 2>&1
  openssl x509 -req -in "$WORKDIR/tls.csr" -CA "$WORKDIR/ca.crt" -CAkey "$WORKDIR/ca.key" -CAcreateserial -days 2 \
    -extfile <(printf 'subjectAltName=DNS:vaultwarden.vw.svc.cluster.local,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n') \
    -out "$WORKDIR/tls.crt" >/dev/null 2>&1

  kubectl create namespace vw >/dev/null
  kubectl -n vw create secret tls vaultwarden-tls --cert="$WORKDIR/tls.crt" --key="$WORKDIR/tls.key" >/dev/null
  kubectl apply -n vw -f - >/dev/null <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: data
  namespace: vw
spec:
  accessModes: [ReadWriteOnce]
  resources: { requests: { storage: 1Gi } }
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: vaultwarden
  namespace: vw
spec:
  replicas: 1
  strategy: { type: Recreate }
  selector:
    matchLabels: { app: vaultwarden }
  template:
    metadata:
      labels: { app: vaultwarden }
    spec:
      containers:
        - name: vaultwarden
          image: $VAULTWARDEN_OLD
          env:
            - { name: SIGNUPS_ALLOWED, value: "true" }
            - { name: ROCKET_PORT, value: "443" }
            - { name: ROCKET_TLS, value: '{certs="/tls/tls.crt",key="/tls/tls.key"}' }
          ports:
            - containerPort: 443
          readinessProbe: { httpGet: { path: /alive, port: 443, scheme: HTTPS }, periodSeconds: 1 }
          volumeMounts:
            - { name: tls, mountPath: /tls }
            - { name: data, mountPath: /data }
      volumes:
        - { name: data, persistentVolumeClaim: { claimName: data } }
        - { name: tls, secret: { secretName: vaultwarden-tls } }
---
apiVersion: v1
kind: Service
metadata:
  name: vaultwarden
  namespace: vw
spec:
  selector: { app: vaultwarden }
  ports:
    - { port: 443, targetPort: 443 }
EOF
  kubectl -n vw rollout status deployment/vaultwarden --timeout=120s

  port_forward_vaultwarden

  seed_account "$TEST_EMAIL"
  bw_item app-test <<<'{"type":1,"name":"test-secret","login":{"username":"myuser","password":"s3cr3t-value-123","uris":[]},"fields":[]}'
  ITEM_ID="$(bw list items --search test-secret | python3 -c 'import json,sys;print(json.load(sys.stdin)[0]["id"])')"

  # What the namespace app-test must not get: the same name elsewhere, and names it lacks.
  bw_item other-app <<<'{"type":1,"name":"test-secret","login":{"username":"other","password":"other-value","uris":[]},"fields":[]}'
  bw_item other-app <<<'{"type":1,"name":"other-secret","login":{"username":"other","password":"other-value","uris":[]},"fields":[]}'
  bw_item "" <<<'{"type":1,"name":"test-secret","login":{"username":"personal","password":"personal-value","uris":[]},"fields":[]}'
  bw_item "" <<<'{"type":1,"name":"personal-secret","login":{"username":"personal","password":"personal-value","uris":[]},"fields":[]}'
  bw_item app-test <<<'{"type":1,"name":"twin-secret","login":{"username":"a","password":"a","uris":[]},"fields":[]}'
  bw_item app-test <<<'{"type":1,"name":"twin-secret","login":{"username":"b","password":"b","uris":[]},"fields":[]}'
}

# Registers an account with an organization that has the collections the CRs need, and
# leaves the Bitwarden CLI logged in to it.
seed_account() {
  local url="https://127.0.0.1:${VW_PORT}" org_id member name id encoded
  log "Creating the account $1 and the organization '$ORG_NAME' in the web vault"
  node "$E2E_DIR/register.js" "$url" "$1" "$TEST_NAME" "$TEST_PASSWORD"
  node "$E2E_DIR/create-org.js" "$url" "$1" "$TEST_PASSWORD" "$ORG_NAME"

  unset BW_SESSION
  bw logout >/dev/null 2>&1 || true
  bw config server "$url" >/dev/null
  BW_SESSION="$(bw login "$1" "$TEST_PASSWORD" --raw)"
  export BW_SESSION
  bw sync >/dev/null

  org_id="$(bw list organizations | python3 -c 'import json,sys;print(json.load(sys.stdin)[0]["id"])')"
  member="$(bw list org-members --organizationid "$org_id" | python3 -c 'import json,sys;print(json.load(sys.stdin)[0]["id"])')"
  echo "$org_id" >"$WORKDIR/organization"
  # "twins" exists twice: the namespace of that name must be refused.
  for name in app-test other-app argocd twins twins; do
    encoded="$(bw encode <<<"{\"organizationId\":\"$org_id\",\"name\":\"$name\",\"externalId\":null,\"groups\":[],\"users\":[{\"id\":\"$member\",\"readOnly\":false,\"hidePasswords\":false,\"manage\":true}]}")"
    id="$(bw create org-collection --organizationid "$org_id" "$encoded" | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])')"
    echo "$id" >"$WORKDIR/collection-$name"
  done
  bw sync >/dev/null
}

# Creates the item given on stdin in a collection, or in the personal vault: bw_item <collection or "">
bw_item() {
  local org="" collection="" encoded
  [ -z "$1" ] || { org="$(cat "$WORKDIR/organization")"; collection="$(cat "$WORKDIR/collection-$1")"; }
  encoded="$(ORG="$org" COLLECTION="$collection" python3 -c '
import json, os, sys
item = json.load(sys.stdin)
item["organizationId"] = os.environ["ORG"] or None
item["collectionIds"] = [os.environ["COLLECTION"]] if os.environ["COLLECTION"] else None
print(json.dumps(item))' | bw encode)"
  bw create item "$encoded" >/dev/null
}

# ---------------------------------------------------------------------------
# Step: upgrade Vaultwarden, keeping the account and items seeded above
# ---------------------------------------------------------------------------
step_upgrade_vaultwarden() {
  log "Upgrading Vaultwarden to $VAULTWARDEN_NEW"
  kubectl -n vw set image deployment/vaultwarden vaultwarden="$VAULTWARDEN_NEW" >/dev/null
  kubectl -n vw rollout status deployment/vaultwarden --timeout=180s
  port_forward_vaultwarden
}

# ---------------------------------------------------------------------------
# Step: deploy operator via the real Helm chart (HA)
# ---------------------------------------------------------------------------
step_deploy_operator() {
  log "Installing operator via Helm chart (replicaCount=2)"
  kubectl create namespace vwo --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl -n vwo create secret generic vaultwarden-operator-credentials \
    --from-literal=VAULTWARDEN_URL="https://vaultwarden.vw.svc.cluster.local" \
    --from-literal=VAULTWARDEN_EMAIL="$TEST_EMAIL" \
    --from-literal=VAULTWARDEN_PASSWORD="$TEST_PASSWORD" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null

  seed_legacy_crs

  # A long refresh interval, so that the steps on refresh-on-miss and force-sync show that
  # they don't just wait for it.
  kubectl -n vwo create configmap vault-ca --from-file=ca.crt="$WORKDIR/ca.crt" >/dev/null
  helm upgrade --install vwo "$ROOT_DIR/charts/vaultwarden-operator" \
    --namespace vwo \
    --set vault.organizationId="$(cat "$WORKDIR/organization")" \
    --set vault.ca.configMap=vault-ca \
    --set vault.cacheRefreshInterval=30m \
    --set vault.cacheMaxAge=31m \
    --set image.repository="${IMAGE_TAG%%:*}" \
    --set image.tag="${IMAGE_TAG##*:}" \
    --set image.pullPolicy=IfNotPresent \
    --set scope.mode=ClusterWide \
    --set replicaCount=2 \
    --wait --timeout=120s

  log "Applying test VaultwardenSecret CR"
  kubectl apply -n app-test -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: test-secret
  namespace: app-test
spec:
  syncInterval: "5m"
  data:
    - key: password
      secretName: test-secret
    # One vault item supplying both halves of a credential pair.
    - key: field_username
      secretName: test-secret
      field: username
    - key: field_password
      secretName: test-secret
      field: password
EOF
}

# ---------------------------------------------------------------------------
# Step: verify happy path
# ---------------------------------------------------------------------------
step_verify_happy_path() {
  log "Verifying happy path"
  # Allow for leader election, vault login, and the startup migration.
  for _ in $(seq 1 60); do
    [ "$(kubectl -n app-test get vaultwardensecret test-secret -o jsonpath='{.status.ready}' 2>/dev/null)" = "true" ] && break
    sleep 1
  done

  local holder value
  holder="$(kubectl -n vwo get lease vaultwarden-operator-leader -o jsonpath='{.spec.holderIdentity}')"
  [ -n "$holder" ] || die "no lease holder found"
  log "lease held by: $holder"

  local ready
  ready="$(kubectl -n app-test get vaultwardensecret test-secret -o jsonpath='{.status.ready}')"
  [ "$ready" = "true" ] || die "VaultwardenSecret status.ready != true (got: $ready)"

  value="$(kubectl -n app-test get secret test-secret -o jsonpath='{.data.password}' | base64 -d)"
  [ "$value" = "s3cr3t-value-123" ] || die "unexpected secret value: $value"

  # Explicit `field` selection reads both login fields of the same item.
  value="$(kubectl -n app-test get secret test-secret -o jsonpath='{.data.field_username}' | base64 -d)"
  [ "$value" = "myuser" ] || die "unexpected value for field: username: $value"
  value="$(kubectl -n app-test get secret test-secret -o jsonpath='{.data.field_password}' | base64 -d)"
  [ "$value" = "s3cr3t-value-123" ] || die "unexpected value for field: password: $value"
  log "happy path OK (secretName and field selection match seeded vault item)"
}

# ---------------------------------------------------------------------------
# Step: upgrade from 0.6.0 (seeded before the chart is installed)
# ---------------------------------------------------------------------------
# Installs the v0.6.0 chart (CRD only, no operator pods) and creates a CR that uses
# the `vaultwardenSecret` alias, as a cluster running 0.6.0 would have it. The
# `helm upgrade --install` that follows then upgrades this release to 1.0.
seed_legacy_crs() {
  log "Seeding a pre-1.0 CR under the v0.6.0 chart"
  mkdir -p "$WORKDIR/v0.6.0"
  git -C "$ROOT_DIR" archive v0.6.0 charts/vaultwarden-operator | tar -x -C "$WORKDIR/v0.6.0"
  helm install vwo "$WORKDIR/v0.6.0/charts/vaultwarden-operator" \
    --namespace vwo \
    --set replicaCount=0 \
    --set networkPolicy.enabled=false \
    --wait --timeout=120s >/dev/null
  kubectl wait --for=condition=Established crd/vaultwardensecrets.secrets.vaultwarden.io --timeout=60s >/dev/null

  kubectl create namespace app-test --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl apply -n app-test -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1alpha1
kind: VaultwardenSecret
metadata:
  name: legacy-alias
  namespace: app-test
spec:
  data:
    # Alias only: must become secretName.
    - key: alias_only
      vaultwardenSecret: test-secret
    # Both set: secretName already won, so the alias is just dropped.
    - key: both
      secretName: test-secret
      vaultwardenSecret: does-not-exist
      field: username
EOF

  # The Secret as 0.6.0 left it: same data, with an owner reference to v1alpha1.
  local uid
  uid="$(kubectl -n app-test get vaultwardensecret legacy-alias -o jsonpath='{.metadata.uid}')"
  kubectl apply -n app-test -f - >/dev/null <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: legacy-alias
  namespace: app-test
  ownerReferences:
    - apiVersion: secrets.vaultwarden.io/v1alpha1
      kind: VaultwardenSecret
      name: legacy-alias
      uid: $uid
      controller: true
      blockOwnerDeletion: true
type: Opaque
stringData:
  alias_only: s3cr3t-value-123
  both: myuser
EOF
}

step_verify_legacy_migration() {
  log "Verifying the startup migration of the vaultwardenSecret alias"
  local stored data
  stored="$(kubectl get crd vaultwardensecrets.secrets.vaultwarden.io -o jsonpath='{.status.storedVersions}')"
  [[ "$stored" == *v1alpha1* && "$stored" == *'"v1"'* ]] || die "unexpected storedVersions: $stored"

  # Read through v1alpha1, whose schema still has the alias, so a leftover would show.
  data="$(kubectl -n app-test get vaultwardensecrets.v1alpha1.secrets.vaultwarden.io legacy-alias \
    -o jsonpath='{.spec.data}' 2>/dev/null)"
  [[ "$data" != *vaultwardenSecret* ]] || die "legacy-alias still uses vaultwardenSecret: $data"
  data="$(kubectl -n app-test get vaultwardensecret legacy-alias -o jsonpath='{.spec.data[*].secretName}')"
  [ "$data" = "test-secret test-secret" ] || die "unexpected secretName values after migration: $data"

  wait_secret_value legacy-alias alias_only "s3cr3t-value-123"
  wait_secret_value legacy-alias both "myuser"

  local leader
  leader="$(kubectl -n vwo get lease vaultwarden-operator-leader -o jsonpath='{.spec.holderIdentity}')"
  grep -q "migrated VaultwardenSecret" <<<"$(kubectl -n vwo logs "$leader")" \
    || die "leader $leader did not log the migration"

  # The operator only notices changes to Secrets that name v1 as their owner's version.
  for _ in $(seq 1 30); do
    data="$(kubectl -n app-test get secret legacy-alias -o jsonpath='{.metadata.ownerReferences[*].apiVersion}')"
    [ "$data" = "secrets.vaultwarden.io/v1" ] && break
    sleep 1
  done
  [ "$data" = "secrets.vaultwarden.io/v1" ] || die "owner reference was not updated to v1: $data"
  kubectl -n app-test delete secret legacy-alias --wait=true >/dev/null
  wait_secret_value legacy-alias alias_only "s3cr3t-value-123"
  log "legacy migration OK (alias, and Secrets owned through v1alpha1)"
}

step_verify_v1alpha1_api() {
  log "Verifying the deprecated v1alpha1 API"
  local out
  local entry expected
  while IFS='|' read -r entry expected; do
    if out="$(kubectl apply -n app-test -f - 2>&1 <<EOF
apiVersion: secrets.vaultwarden.io/v1alpha1
kind: VaultwardenSecret
metadata:
  name: legacy-rejected
  namespace: app-test
spec:
  data:
    - $entry
EOF
    )"; then
      die "an invalid v1alpha1 CR was accepted ($entry): $out"
    fi
    [[ "$out" == *"$expected"* ]] || die "rejection of $entry did not say '$expected': $out"
  done <<'EOF'
{key: a, vaultwardenSecret: test-secret}|vaultwardenSecret was removed in 1.0; rename it to secretName
{key: a, secretName: test-secret, vaultwardenSecret: test-secret}|vaultwardenSecret was removed in 1.0; rename it to secretName
{key: a}|secretName is required
EOF

  out="$(kubectl apply -n app-test -f - 2>&1 <<'EOF'
apiVersion: secrets.vaultwarden.io/v1alpha1
kind: VaultwardenSecret
metadata:
  name: alpha-plain
  namespace: app-test
spec:
  data:
    - key: password
      secretName: test-secret
EOF
  )" || die "plain v1alpha1 CR was rejected: $out"
  [[ "$out" == *"deprecated and will be removed in a future release"* ]] \
    || die "no deprecation warning for v1alpha1: $out"
  wait_secret_value alpha-plain password "s3cr3t-value-123"
  kubectl -n app-test delete vaultwardensecret alpha-plain --wait=true >/dev/null
  log "v1alpha1 API OK (alias rejected, plain CR syncs with a deprecation warning)"
}


# ---------------------------------------------------------------------------
# Step: a namespace reads only the collection that has its name
# ---------------------------------------------------------------------------
# Applies a CR that has to fail: expect_refused <namespace> <name> <one-line spec> <error>
expect_refused() {
  local err=""
  kubectl apply -f - >/dev/null <<EOF
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata: { name: $2, namespace: $1 }
spec: $3
EOF
  for _ in $(seq 1 60); do
    err="$(kubectl -n "$1" get vws "$2" -o jsonpath='{.status.lastSyncError}' 2>/dev/null || true)"
    [[ "$err" == *"$4"* ]] && break
    sleep 1
  done
  [[ "$err" == *"$4"* ]] || die "expected lastSyncError of $1/$2 to contain '$4', got: $err"
  [ "$(kubectl -n "$1" get vws "$2" -o jsonpath='{.status.ready}')" != "true" ] || die "$1/$2 is ready"
  local secret
  secret="$(kubectl -n "$1" get secret "$2" --ignore-not-found -o name)" || die "cannot look for Secrets"
  [ -z "$secret" ] || die "a Secret was written for $1/$2"
}

step_verify_isolation() {
  log "Verifying that a namespace reads only the collection that has its name"
  kubectl create namespace other-app >/dev/null
  kubectl create namespace twins >/dev/null
  kubectl create namespace no-collection >/dev/null

  kubectl apply -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata: { name: own, namespace: other-app }
spec: { data: [{ key: password, secretName: test-secret }] }
EOF
  local value=""
  for _ in $(seq 1 60); do
    value="$(kubectl -n other-app get secret own -o jsonpath='{.data.password}' 2>/dev/null | base64 -d || true)"
    [ -n "$value" ] && break
    sleep 1
  done
  [ "$value" = "other-value" ] || die "other-app did not get the entry of its own collection: '$value'"

  expect_refused app-test foreign '{ data: [{ key: a, secretName: other-secret }] }' 'not found in collection "app-test"'
  expect_refused app-test personal '{ data: [{ key: a, secretName: personal-secret }] }' 'not found in collection "app-test"'
  expect_refused app-test twin-item '{ data: [{ key: a, secretName: twin-secret }] }' 'items in the collection are named'
  expect_refused app-test default-vault "{ defaultVault: $ORG_NAME, data: [{ key: a, secretName: test-secret }] }" 'is not supported'
  expect_refused app-test test-secret-badvault "{ data: [{ key: password, secretName: test-secret, vault: $ORG_NAME }] }" 'is not supported'
  expect_refused twins twins '{ data: [{ key: a, secretName: test-secret }] }' 'more than one collection is named'
  expect_refused no-collection none '{ data: [{ key: a, secretName: test-secret }] }' 'no collection is named'

  # test-secret-badvault stays for step_verify_status_error_clears, which repairs it.
  kubectl -n app-test delete vws foreign personal twin-item default-vault >/dev/null
  kubectl delete namespace other-app twins no-collection --wait=false >/dev/null
  # Either interval used to end the operator, and with it the syncs of all namespaces.
  expect_refused app-test odd-interval \
    '{ syncInterval: "5é", data: [{ key: password, secretName: test-secret }] }' 'unknown unit'
  expect_refused app-test long-interval \
    '{ syncInterval: "100000h", data: [{ key: password, secretName: test-secret }] }' 'at most a year'
  [ -z "$(kubectl -n vwo get pods -o jsonpath='{.items[*].status.containerStatuses[?(@.restartCount>0)].name}')" ] \
    || die "an operator pod restarted"
  log "isolation OK"
}

# ---------------------------------------------------------------------------
# Step: status.lastSyncError clears on a subsequent successful sync
#
# Regression test: a JSON merge patch that omits a key leaves the existing
# server-side value alone, so a status struct that serializes an empty
# lastSyncError as "absent" (via skip_serializing_if) never actually clears
# it. This fixes test-secret-badvault (left failing by the previous step)
# and confirms lastSyncError is gone, not just stale, once the sync succeeds.
# ---------------------------------------------------------------------------
step_verify_status_error_clears() {
  log "Verifying status.lastSyncError clears once a failing VaultwardenSecret starts succeeding"

  kubectl -n app-test patch vaultwardensecret test-secret-badvault --type=merge \
    -p '{"spec":{"data":[{"key":"password","secretName":"test-secret"}]}}' >/dev/null

  local ready err
  ready="false"
  for _ in $(seq 1 30); do
    ready="$(kubectl -n app-test get vaultwardensecret test-secret-badvault -o jsonpath='{.status.ready}' 2>/dev/null || true)"
    [ "$ready" = "true" ] && break
    sleep 1
  done
  [ "$ready" = "true" ] || die "test-secret-badvault never became ready after fixing its vault scope"

  err="$(kubectl -n app-test get vaultwardensecret test-secret-badvault -o jsonpath='{.status.lastSyncError}' 2>/dev/null || true)"
  [ -z "$err" ] || die "status.lastSyncError is still set after a successful sync: $err"

  local value
  value="$(kubectl -n app-test get secret test-secret-badvault -o jsonpath='{.data.password}' | base64 -d)"
  [ "$value" = "s3cr3t-value-123" ] || die "unexpected secret value after fixing vault scope: $value"

  kubectl -n app-test delete vaultwardensecret test-secret-badvault --wait=false >/dev/null
  log "status.lastSyncError clears OK (no longer sticks around after the sync that fixed it)"
}

# ---------------------------------------------------------------------------
# Step: metrics and Events (uses the CR that the two steps before broke and fixed)
# ---------------------------------------------------------------------------
pod_metrics() {
  kubectl get --raw "/api/v1/namespaces/vwo/pods/$1:8081/proxy/metrics"
}

step_verify_monitoring() {
  log "Verifying metrics and Events"
  local leader pod out reason seen
  leader="$(kubectl -n vwo get lease vaultwarden-operator-leader -o jsonpath='{.spec.holderIdentity}')"
  for pod in $(kubectl -n vwo get pods -l app.kubernetes.io/instance=vwo -o jsonpath='{.items[*].metadata.name}'); do
    out="$(pod_metrics "$pod")"
    if [ "$pod" = "$leader" ]; then
      for line in 'vaultwarden_operator_leader 1' \
        'vaultwarden_operator_vault_refresh_interval_seconds 1800' \
        'vaultwarden_operator_secret_ready{namespace="app-test",name="test-secret"} 1'; do
        grep -qxF "$line" <<<"$out" || die "leader metrics lack '$line':
$out"
      done
      grep -q '^vaultwarden_operator_vault_last_refresh_timestamp_seconds [0-9]' <<<"$out" \
        || die "leader metrics lack the vault refresh time"
      grep -q '^vaultwarden_operator_syncs_total{result="error"} [1-9]' <<<"$out" \
        || die "leader metrics did not count the failed sync"
    else
      grep -qxF 'vaultwarden_operator_leader 0' <<<"$out" || die "standby $pod reports to be leader"
    fi
  done

  for reason in SyncFailed SyncRecovered; do
    seen=""
    for _ in $(seq 1 20); do
      seen="$(kubectl -n app-test get events -o name \
        --field-selector "involvedObject.name=test-secret-badvault,reason=$reason")"
      [ -n "$seen" ] && break
      sleep 1
    done
    [ -n "$seen" ] || die "no $reason Event for test-secret-badvault"
  done
  log "metrics and Events OK"
}

# ---------------------------------------------------------------------------
# Step: NetworkPolicy
# ---------------------------------------------------------------------------
# The operator already works under the policy. Check that it is really enforced, with a
# pod that has the operator's labels.
step_verify_network_policy() {
  log "Verifying that the NetworkPolicy is enforced"
  local dns_ip
  dns_ip="$(kubectl -n kube-system get pods -l k8s-app=kube-dns -o jsonpath='{.items[0].status.podIP}')"
  kubectl -n vwo run netpol-probe --image=busybox:1.38 --restart=Never \
    --labels=app.kubernetes.io/name=vaultwarden-operator,app.kubernetes.io/instance=vwo \
    --command -- sleep 600 >/dev/null
  kubectl run netpol-control -n default --image=busybox:1.38 --restart=Never \
    --command -- sleep 600 >/dev/null
  kubectl -n vwo wait --for=condition=Ready pod/netpol-probe --timeout=60s >/dev/null
  kubectl -n default wait --for=condition=Ready pod/netpol-control --timeout=60s >/dev/null

  # CoreDNS serves metrics on 9153, which the policy doesn't list.
  kubectl -n default exec netpol-control -- nc -z -w 3 "$dns_ip" 9153 \
    || die "port 9153 is not reachable even without the policy (test invalid)"
  kubectl -n vwo exec netpol-probe -- nc -z -w 3 "$dns_ip" 53 \
    || die "the NetworkPolicy blocks DNS"
  if kubectl -n vwo exec netpol-probe -- nc -z -w 3 "$dns_ip" 9153 2>/dev/null; then
    die "the NetworkPolicy does not block port 9153"
  fi
  local operator_ip
  operator_ip="$(kubectl -n vwo get pods -l app.kubernetes.io/instance=vwo \
    --field-selector metadata.name!=netpol-probe -o jsonpath='{.items[0].status.podIP}')"
  if kubectl -n default exec netpol-control -- nc -z -w 3 "$operator_ip" 8081 2>/dev/null; then
    die "the NetworkPolicy lets any pod read the metrics"
  fi
  helm upgrade vwo "$ROOT_DIR/charts/vaultwarden-operator" --namespace vwo --reuse-values \
    --set-json 'networkPolicy.monitoring=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"default"}}}]' >/dev/null
  local open=false
  for _ in $(seq 1 15); do
    kubectl -n default exec netpol-control -- nc -z -w 3 "$operator_ip" 8081 2>/dev/null && { open=true; break; }
    sleep 1
  done
  [ "$open" = true ] || die "networkPolicy.monitoring does not let monitoring in"
  kubectl -n vwo delete pod netpol-probe --now >/dev/null
  kubectl -n default delete pod netpol-control --now >/dev/null
  log "NetworkPolicy OK"
}

# ---------------------------------------------------------------------------
# Step: refresh-on-miss
#
# A cache miss triggers one on-demand vault re-sync (subject to a cooldown)
# before failing, so a just-created vault item becomes visible without
# waiting for the 30min background refresh. Uses a short syncInterval so the
# reconciler retries often enough to observe the on-demand refresh land.
# ---------------------------------------------------------------------------
step_verify_refresh_on_miss() {
  log "Verifying a cache miss triggers an on-demand refresh instead of waiting for the background timer"

  kubectl apply -n app-test -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: test-secret-refresh-miss
  namespace: app-test
spec:
  syncInterval: "10s"
  data:
    - key: password
      secretName: refresh-miss-secret
EOF

  local err=""
  for _ in $(seq 1 20); do
    err="$(kubectl -n app-test get vaultwardensecret test-secret-refresh-miss -o jsonpath='{.status.lastSyncError}' 2>/dev/null || true)"
    [ -n "$err" ] && break
    sleep 1
  done
  [ -n "$err" ] || die "expected an initial cache-miss failure for test-secret-refresh-miss, got none"

  log "Creating the previously-missing vault item"
  local item_json="$WORKDIR/refresh-miss-item.json"
  cat >"$item_json" <<EOF
{"organizationId":null,"folderId":null,"type":1,"name":"refresh-miss-secret","notes":null,"favorite":false,"reprompt":0,"login":{"username":"refreshuser","password":"refresh-value-789","totp":null,"uris":[]},"fields":[],"passwordHistory":[]}
EOF
  bw_item app-test <"$item_json"

  # Well under the 30min background refresh interval, but comfortably past the
  # ~30s on-demand refresh cooldown plus a couple of 10s reconcile retries.
  local value=""
  for _ in $(seq 1 120); do
    value="$(kubectl -n app-test get secret test-secret-refresh-miss -o jsonpath='{.data.password}' 2>/dev/null | base64 -d 2>/dev/null || true)"
    [ "$value" = "refresh-value-789" ] && break
    sleep 1
  done
  [ "$value" = "refresh-value-789" ] || die "recreated vault item did not become visible via on-demand refresh (got: $value)"

  kubectl -n app-test delete vaultwardensecret test-secret-refresh-miss --wait=false >/dev/null
  log "refresh-on-miss OK (recreated item became visible without waiting for the background refresh)"
}

# ---------------------------------------------------------------------------
# Step: force-sync annotation
#
# `kubectl annotate vws <name> secrets.vaultwarden.io/force-sync=1` must bypass
# both the CR's syncInterval and the vault cache: a rotated vault value has to
# land in seconds, not after the 30min background refresh. The operator removes
# the annotation once handled, so the identical command must work twice in a
# row without --overwrite.
# ---------------------------------------------------------------------------
wait_force_sync_annotation_cleared() {
  local ann="x"
  for _ in $(seq 1 30); do
    ann="$(kubectl -n app-test get vaultwardensecret test-secret-force-sync -o jsonpath='{.metadata.annotations.secrets\.vaultwarden\.io/force-sync}')"
    [ -z "$ann" ] && return 0
    sleep 1
  done
  die "force-sync annotation was not removed by the operator ($1)"
}

step_verify_force_sync() {
  log "Verifying the force-sync annotation bypasses the vault cache"

  local item_json="$WORKDIR/force-sync-item.json"
  cat >"$item_json" <<EOF
{"organizationId":null,"folderId":null,"type":1,"name":"force-sync-secret","notes":null,"favorite":false,"reprompt":0,"login":{"username":"forceuser","password":"force-value-1","totp":null,"uris":[]},"fields":[],"passwordHistory":[]}
EOF
  bw_item app-test <"$item_json"
  local item_id encoded
  item_id="$(bw list items --search force-sync-secret | python3 -c 'import json,sys;print(json.load(sys.stdin)[0]["id"])')"

  # Default (5m) syncInterval on purpose: nothing but the annotation should be
  # able to refresh this Secret within the windows asserted below.
  kubectl apply -n app-test -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: test-secret-force-sync
  namespace: app-test
spec:
  data:
    - key: password
      secretName: force-sync-secret
EOF

  # The item was created moments ago, so the first reconcile may miss inside the
  # ~30s refresh-on-miss cooldown and then not retry for 5m. Nudge with the
  # annotation itself (a no-op error while one is still pending).
  local value=""
  for _ in $(seq 1 60); do
    value="$(kubectl -n app-test get secret test-secret-force-sync -o jsonpath='{.data.password}' 2>/dev/null | base64 -d 2>/dev/null || true)"
    [ "$value" = "force-value-1" ] && break
    kubectl -n app-test annotate vaultwardensecret test-secret-force-sync \
      secrets.vaultwarden.io/force-sync=1 >/dev/null 2>&1 || true
    sleep 2
  done
  [ "$value" = "force-value-1" ] || die "initial sync of test-secret-force-sync failed (got: $value)"

  local round new_value updated
  for round in 2 3; do
    new_value="force-value-${round}"
    log "Rotating vault item to ${new_value} and force-syncing"
    updated="$(bw get item "$item_id" | NEW_VALUE="$new_value" python3 -c 'import json,os,sys; d=json.load(sys.stdin); d["login"]["password"]=os.environ["NEW_VALUE"]; print(json.dumps(d))')"
    encoded="$(echo "$updated" | bw encode)"
    bw edit item "$item_id" "$encoded" >/dev/null

    # The exact same command each round (no --overwrite) proves repeatability;
    # it only succeeds if the operator removed the previous annotation.
    wait_force_sync_annotation_cleared "before rotating to ${new_value}"
    kubectl -n app-test annotate vaultwardensecret test-secret-force-sync \
      secrets.vaultwarden.io/force-sync=1 >/dev/null

    value=""
    for _ in $(seq 1 30); do
      value="$(kubectl -n app-test get secret test-secret-force-sync -o jsonpath='{.data.password}' | base64 -d)"
      [ "$value" = "$new_value" ] && break
      sleep 1
    done
    [ "$value" = "$new_value" ] || die "force-sync did not pick up the rotated value within 30s (got: $value)"
  done

  wait_force_sync_annotation_cleared "after the final sync"

  kubectl -n app-test delete vaultwardensecret test-secret-force-sync --wait=false >/dev/null
  log "force-sync OK (rotated values landed in seconds, twice, and the annotation was removed each time)"
}

# ---------------------------------------------------------------------------
# Step: failover
# ---------------------------------------------------------------------------
step_verify_failover() {
  log "Verifying failover"
  local old_holder new_holder
  old_holder="$(kubectl -n vwo get lease vaultwarden-operator-leader -o jsonpath='{.spec.holderIdentity}')"
  kubectl -n vwo delete pod "$old_holder"

  new_holder=""
  for _ in $(seq 1 30); do
    new_holder="$(kubectl -n vwo get lease vaultwarden-operator-leader -o jsonpath='{.spec.holderIdentity}' 2>/dev/null || true)"
    [ -n "$new_holder" ] && [ "$new_holder" != "$old_holder" ] && break
    sleep 1
  done
  [ -n "$new_holder" ] && [ "$new_holder" != "$old_holder" ] || die "no new leader took over after deleting $old_holder"
  log "failover OK: leadership moved from $old_holder to $new_holder"

  log "Rotating a vault item to verify that the new leader syncs"
  local updated
  updated="$(bw get item "$ITEM_ID" | python3 -c 'import json,sys; d=json.load(sys.stdin); d["login"]["password"]="rotated-value-456"; print(json.dumps(d))')"
  local encoded
  encoded="$(echo "$updated" | bw encode)"
  bw edit item "$ITEM_ID" "$encoded" >/dev/null

  # A second CR, whose Secret can only come from the new leader.
  kubectl apply -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: after-failover
  namespace: app-test
  annotations: { secrets.vaultwarden.io/force-sync: "1" }
spec: { data: [{ key: password, secretName: test-secret }] }
EOF
  wait_secret_value after-failover password "rotated-value-456"
  log "post-failover reconciliation OK"
}

# ---------------------------------------------------------------------------
# Step: value sources, exact matching, and managed-Secret ownership
# ---------------------------------------------------------------------------
# Prints one decoded key of a Secret in app-test (empty if absent).
secret_value() {
  kubectl -n app-test get secret "$1" -o "jsonpath={.data.$2}" 2>/dev/null | base64 -d 2>/dev/null || true
}

# Waits until the CR's lastSyncError contains the given text: wait_sync_error <name> <text> [<seconds>]
wait_sync_error() {
  local err=""
  for _ in $(seq 1 "${3:-60}"); do
    err="$(kubectl -n app-test get vaultwardensecret "$1" -o jsonpath='{.status.lastSyncError}' 2>/dev/null || true)"
    [[ "$err" == *"$2"* ]] && return 0
    sleep 1
  done
  die "expected lastSyncError of $1 to contain '$2', got: $err"
}

# Waits until a key of a Secret in app-test has the given value.
wait_secret_value() {
  local value=""
  for _ in $(seq 1 60); do
    value="$(secret_value "$1" "$2")"
    [ "$value" = "$3" ] && return 0
    sleep 1
  done
  die "expected key $2 of Secret $1 to be '$3', got: '$value'"
}

step_verify_sources_and_ownership() {
  log "Verifying notes/uri/customField sources"
  local item_json="$WORKDIR/sources-item.json"
  cat >"$item_json" <<'EOF'
{"organizationId":null,"folderId":null,"type":1,"name":"sources-secret-full","notes":"line 1\nline 2","favorite":false,"reprompt":0,"login":{"username":"srcuser","password":"srcpass","totp":null,"uris":[{"match":null,"uri":"https://s3.example.com"}]},"fields":[{"name":"bucket","value":"backups","type":0}],"passwordHistory":[]}
EOF
  bw_item app-test <"$item_json"

  # A Secret the CR doesn't own must survive until adoption is requested.
  kubectl -n app-test create secret generic test-sources --from-literal=theirs=keep-me >/dev/null

  # The annotation makes the first sync see the item created just above.
  kubectl apply -n app-test -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: test-sources
  namespace: app-test
  annotations:
    secrets.vaultwarden.io/force-sync: "1"
spec:
  data:
    - key: notes
      secretName: sources-secret-full
      field: notes
    - key: uri
      secretName: sources-secret-full
      field: uri
    - key: bucket
      secretName: sources-secret-full
      customField: bucket
EOF
  wait_sync_error test-sources "not managed by this VaultwardenSecret"
  [ "$(secret_value test-sources theirs)" = "keep-me" ] || die "unowned Secret was modified"

  kubectl -n app-test patch vaultwardensecret test-sources --type=merge \
    -p '{"spec":{"adoptExistingSecret":true}}' >/dev/null
  wait_secret_value test-sources bucket "backups"
  wait_secret_value test-sources uri "https://s3.example.com"
  wait_secret_value test-sources notes $'line 1\nline 2'
  [ -z "$(secret_value test-sources theirs)" ] || die "adopted Secret kept its old data"

  log "Verifying that keys dropped from the CR, or added by hand, are removed"
  kubectl -n app-test patch vaultwardensecret test-sources --type=merge \
    -p '{"spec":{"data":[{"key":"password","secretName":"sources-secret-full"}]}}' >/dev/null
  wait_secret_value test-sources password "srcpass"
  wait_secret_value test-sources bucket ""
  kubectl -n app-test patch secret test-sources --type=merge \
    -p '{"stringData":{"manual":"x"}}' >/dev/null
  wait_secret_value test-sources manual ""
  wait_secret_value test-sources password "srcpass"

  log "Verifying that a partial item name no longer matches"
  kubectl -n app-test patch vaultwardensecret test-sources --type=merge \
    -p '{"spec":{"data":[{"key":"password","secretName":"sources-secret"}]}}' >/dev/null
  wait_sync_error test-sources 'secret "sources-secret" not found'
  [ "$(secret_value test-sources password)" = "srcpass" ] || die "failed sync modified the Secret"

  kubectl -n app-test delete vaultwardensecret test-sources --wait=false >/dev/null
  log "sources, ownership, and exact matching OK"
}

# ---------------------------------------------------------------------------
# Step: labels, annotations, and type of the managed Secret (spec.target)
# ---------------------------------------------------------------------------
# Prints a jsonpath of a resource in the argocd namespace (empty if absent).
argocd_get() {
  kubectl -n argocd get "$1" "$2" -o "jsonpath=$3" 2>/dev/null || true
}

# Waits until a jsonpath of a resource in the argocd namespace has the given value.
wait_argocd() {
  local value=""
  for _ in $(seq 1 60); do
    value="$(argocd_get "$1" "$2" "$3")"
    [ "$value" = "$4" ] && return 0
    sleep 1
  done
  die "expected $3 of $1 $2 to be '$4', got: '$value' (lastSyncError: $(argocd_get vws "$2" '{.status.lastSyncError}'))"
}

# Waits until lastSyncError of the CR repo-lugnote contains the given text.
wait_target_error() {
  local err=""
  for _ in $(seq 1 60); do
    err="$(argocd_get vws repo-lugnote '{.status.lastSyncError}')"
    [[ "$err" == *"$1"* ]] && return 0
    sleep 1
  done
  die "expected lastSyncError of repo-lugnote to contain '$1', got: $err"
}

patch_target() {
  kubectl -n argocd patch vws repo-lugnote --type=merge -p "{\"spec\":{\"target\":$1}}" >/dev/null
}

step_verify_target() {
  log "Verifying spec.target with an ArgoCD repository credential"
  local item_json="$WORKDIR/target-item.json"
  cat >"$item_json" <<'EOF'
{"organizationId":null,"folderId":null,"type":1,"name":"argocd-gitea-lugnote","notes":null,"favorite":false,"reprompt":0,"login":{"username":"argocd","password":"gitea-token","totp":null,"uris":[{"match":null,"uri":"https://git.home.shdw.pw/jordan/LugNote.git"}]},"fields":[],"passwordHistory":[]}
EOF
  bw_item argocd <"$item_json"

  kubectl create namespace argocd >/dev/null
  kubectl apply -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: repo-lugnote
  namespace: argocd
spec:
  target:
    labels:
      argocd.argoproj.io/secret-type: repository
  data:
    - key: url                 # https://git.home.shdw.pw/jordan/LugNote.git
      secretName: argocd-gitea-lugnote
      field: uri
    - key: username
      secretName: argocd-gitea-lugnote
      field: username
    - key: password            # read-only Gitea token
      secretName: argocd-gitea-lugnote
      field: password
EOF
  # Make the operator see the item created just above.
  kubectl -n argocd annotate --overwrite vws repo-lugnote secrets.vaultwarden.io/force-sync=1 >/dev/null

  local argocd_label='{.metadata.labels.argocd\.argoproj\.io/secret-type}'
  local managed_by='{.metadata.labels.app\.kubernetes\.io/managed-by}'
  wait_argocd secret repo-lugnote "$argocd_label" repository
  wait_argocd vws repo-lugnote '{.status.ready}' true
  # ArgoCD finds its repositories with this selector.
  [ "$(kubectl -n argocd get secret -l argocd.argoproj.io/secret-type=repository -o name)" = "secret/repo-lugnote" ] \
    || die "ArgoCD's label selector does not find the Secret"
  [ "$(argocd_get secret repo-lugnote '{.data.url}' | base64 -d)" = "https://git.home.shdw.pw/jordan/LugNote.git" ] || die "wrong url"
  [ "$(argocd_get secret repo-lugnote '{.data.username}' | base64 -d)" = "argocd" ] || die "wrong username"
  [ "$(argocd_get secret repo-lugnote '{.data.password}' | base64 -d)" = "gitea-token" ] || die "wrong password"
  [ "$(argocd_get secret repo-lugnote '{.type}')" = "Opaque" ] || die "type is not Opaque by default"

  log "Verifying that labels and annotations are added, edited, and removed, and hand-added ones survive"
  kubectl -n argocd label secret repo-lugnote manual=keep >/dev/null
  kubectl -n argocd annotate secret repo-lugnote manual=keep >/dev/null
  patch_target '{"labels":{"team":"a"},"annotations":{"note":"x"}}'
  wait_argocd secret repo-lugnote '{.metadata.labels.team}' a
  wait_argocd secret repo-lugnote '{.metadata.annotations.note}' x
  patch_target '{"labels":{"team":"b"}}'
  wait_argocd secret repo-lugnote '{.metadata.labels.team}' b
  patch_target '{"labels":{"team":null},"annotations":null}'
  wait_argocd secret repo-lugnote '{.metadata.labels.team}' ""
  wait_argocd secret repo-lugnote '{.metadata.annotations.note}' ""
  [ "$(argocd_get secret repo-lugnote "$argocd_label")" = "repository" ] || die "a label still in the CR was removed"
  [ "$(argocd_get secret repo-lugnote '{.metadata.labels.manual}')" = "keep" ] || die "hand-added label was removed"
  [ "$(argocd_get secret repo-lugnote '{.metadata.annotations.manual}')" = "keep" ] || die "hand-added annotation was removed"

  log "Verifying that a bad target fails the sync and leaves the Secret alone"
  local uid
  uid="$(argocd_get secret repo-lugnote '{.metadata.uid}')"
  patch_target '{"labels":{"app.kubernetes.io/managed-by":"me"}}'
  wait_target_error "can't be overridden"
  patch_target '{"labels":{"app.kubernetes.io/managed-by":null,"team":"not valid!"}}'
  wait_target_error "metadata.labels"
  # The new type is fine, but the label isn't: the old Secret must not be deleted for it.
  patch_target '{"type":"kubernetes.io/tls"}'
  wait_target_error "tls.crt, tls.key"
  patch_target '{"type":"kubernetes.io/basic-auth"}'
  wait_target_error "metadata.labels"
  [ "$(argocd_get secret repo-lugnote '{.metadata.uid}')" = "$uid" ] || die "a rejected target replaced the Secret"
  [ "$(argocd_get secret repo-lugnote "$managed_by")" = "vaultwarden-operator" ] || die "managed-by label was changed"

  log "Verifying that a type change recreates the Secret"
  patch_target '{"labels":{"team":null}}'
  wait_argocd secret repo-lugnote '{.type}' kubernetes.io/basic-auth
  wait_argocd vws repo-lugnote '{.status.ready}' true
  wait_argocd vws repo-lugnote '{.status.lastRecreation.reason}' \
    'type changed from "Opaque" to "kubernetes.io/basic-auth"'
  [ "$(argocd_get secret repo-lugnote '{.metadata.uid}')" != "$uid" ] || die "Secret was not recreated"
  [ "$(argocd_get secret repo-lugnote "$argocd_label")" = "repository" ] || die "recreated Secret lost its target label"
  [ "$(argocd_get secret repo-lugnote '{.metadata.labels.manual}')" = "keep" ] || die "recreated Secret lost a hand-added label"
  [ "$(argocd_get secret repo-lugnote '{.data.password}' | base64 -d)" = "gitea-token" ] || die "recreated Secret has wrong data"

  # The sync triggered by the new Secret must neither loop nor drop lastRecreation.
  uid="$(argocd_get secret repo-lugnote '{.metadata.uid}{.metadata.resourceVersion}')"
  sleep 5
  [ "$(argocd_get secret repo-lugnote '{.metadata.uid}{.metadata.resourceVersion}')" = "$uid" ] || die "Secret keeps being rewritten"
  [ -n "$(argocd_get vws repo-lugnote '{.status.lastRecreation.time}')" ] || die "status.lastRecreation was dropped"

  log "Verifying that the target is applied to an adopted Secret"
  kubectl -n argocd create secret generic repo-adopted --from-literal=theirs=x >/dev/null
  kubectl -n argocd label secret repo-adopted manual=keep >/dev/null
  kubectl apply -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: repo-adopted
  namespace: argocd
spec:
  adoptExistingSecret: true
  target:
    labels:
      team: a
    type: kubernetes.io/basic-auth
  data:
    - key: password
      secretName: argocd-gitea-lugnote
EOF
  wait_argocd secret repo-adopted '{.type}' kubernetes.io/basic-auth
  [ "$(argocd_get secret repo-adopted '{.metadata.labels.team}')" = "a" ] || die "target label missing on adopted Secret"
  [ "$(argocd_get secret repo-adopted '{.metadata.labels.manual}')" = "keep" ] || die "adopted Secret lost a hand-added label"
  [ -z "$(argocd_get secret repo-adopted '{.data.theirs}')" ] || die "adopted Secret kept its old data"

  kubectl -n argocd delete vws --all >/dev/null
  log "spec.target OK"
}

# ---------------------------------------------------------------------------
# Step: outage, revoked membership, refused credentials
# ---------------------------------------------------------------------------
# Runs SQL on the database of Vaultwarden.
vault_sql() {
  kubectl -n vw exec -i vault-db -- python3 - "$1" <<'PYEOF'
import sqlite3, sys
db = sqlite3.connect("/data/db.sqlite3", timeout=20)
changed = db.execute(sys.argv[1]).rowcount
db.commit()
sys.exit(changed < 1)
PYEOF
}

wait_ready() {
  for _ in $(seq 1 "$2"); do
    [ "$(kubectl -n app-test get vws "$1" -o jsonpath='{.status.ready}')" = "true" ] && return 0
    sleep 1
  done
  die "$1 did not recover: $(kubectl -n app-test get vws "$1" -o jsonpath='{.status.lastSyncError}')"
}

step_verify_failures() {
  log "Verifying that failures leave Secrets in place and end without a restart"
  helm upgrade vwo "$ROOT_DIR/charts/vaultwarden-operator" --namespace vwo --reuse-values \
    --set vault.cacheRefreshInterval=15s --set vault.cacheMaxAge=45s --wait --timeout=120s >/dev/null
  kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: { name: vault-db, namespace: vw }
spec:
  containers:
    - name: python
      image: python:3.14-alpine
      command: [sleep, "3600"]
      volumeMounts: [{ name: data, mountPath: /data }]
  volumes:
    - { name: data, persistentVolumeClaim: { claimName: data } }
EOF
  kubectl -n vw wait --for=condition=Ready pod/vault-db --timeout=120s >/dev/null
  # Syncs often, so that it notices each failure.
  kubectl apply -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata: { name: survivor, namespace: app-test }
spec: { syncInterval: 10s, data: [{ key: username, secretName: test-secret, field: username }] }
EOF
  wait_secret_value survivor username myuser
  local before pods
  before="$(kubectl -n app-test get secret survivor -o jsonpath='{.metadata.uid} {.metadata.resourceVersion} {.data}')"
  pods="$(operator_pods)"

  log "Outage: Vaultwarden is gone"
  kubectl -n vw scale deployment/vaultwarden --replicas=0 >/dev/null
  kubectl -n vw wait --for=delete pod -l app=vaultwarden --timeout=60s >/dev/null
  kubectl -n app-test annotate vws survivor secrets.vaultwarden.io/force-sync=1 >/dev/null
  wait_sync_error survivor "forced vault refresh failed" 30
  # The syncs after it read the copy, which is still young enough.
  for _ in $(seq 1 12); do
    [ "$(kubectl -n app-test get vws survivor -o jsonpath='{.status.ready}')" = false ] \
      || die "a sync from the old copy hid the failed forced one"
    sleep 1
  done
  wait_sync_error survivor "copy of the vault is too old" 120
  check_survivor "$before" "the outage"
  kubectl -n vw scale deployment/vaultwarden --replicas=1 >/dev/null
  kubectl -n vw rollout status deployment/vaultwarden --timeout=120s >/dev/null
  wait_ready survivor 150

  log "The operator's account loses its membership"
  # Vaultwarden marks a revoked member by taking 128 off its status.
  vault_sql "UPDATE users_organizations SET status = status - 128" || die "could not revoke the membership"
  wait_sync_error survivor "not a member" 60
  check_survivor "$before" "the revoked membership"
  vault_sql "UPDATE users_organizations SET status = status + 128" || die "could not restore the membership"
  wait_ready survivor 150

  log "Vaultwarden refuses the password, then the Secret gets the right one"
  kubectl -n vwo patch secret vaultwarden-operator-credentials --type=merge \
    -p '{"stringData":{"VAULTWARDEN_PASSWORD":"not-the-password"}}' >/dev/null
  sleep 90 # until the kubelet has passed it on
  # Ends all sessions the way a changed password does: new stamp, new refresh tokens.
  vault_sql "UPDATE users SET security_stamp = lower(hex(randomblob(16))) WHERE email = '$TEST_EMAIL'" \
    || die "could not end the access tokens"
  vault_sql "UPDATE devices SET refresh_token = lower(hex(randomblob(32)))" || die "could not end the refresh tokens"
  wait_sync_error survivor "copy of the vault is too old" 120
  check_survivor "$before" "the refused password"
  local leader logs
  leader="$(kubectl -n vwo get lease vaultwarden-operator-leader -o jsonpath='{.spec.holderIdentity}')"
  logs="$(kubectl -n vwo logs "$leader")"
  grep -q "Vaultwarden refuses the email, the password" <<<"$logs" || die "the log does not name the refused login"
  ! grep -q -e "not-the-password" -e "$TEST_PASSWORD" -e "s3cr3t-value-123" <<<"$logs" || die "the log contains a secret"
  kubectl -n vwo patch secret vaultwarden-operator-credentials --type=merge \
    -p "{\"stringData\":{\"VAULTWARDEN_PASSWORD\":\"$TEST_PASSWORD\"}}" >/dev/null
  wait_ready survivor 240
  check_survivor "$before" "the changed password"

  [ "$(operator_pods)" = "$pods" ] || die "an operator pod was restarted"
  kubectl -n app-test delete vws survivor --wait=false >/dev/null
  kubectl -n vw delete pod vault-db --now >/dev/null
  port_forward_vaultwarden
  bw login --check >/dev/null 2>&1 || true
  bw logout >/dev/null 2>&1 || true
  unset BW_SESSION
  BW_SESSION="$(bw login "$TEST_EMAIL" "$TEST_PASSWORD" --raw)"
  export BW_SESSION
  bw sync >/dev/null
  log "failures OK (Secrets stayed the same, and syncs recovered without a restart)"
}

operator_pods() {
  kubectl -n vwo get pods -l app.kubernetes.io/instance=vwo \
    -o jsonpath='{range .items[*]}{.metadata.uid}{.status.containerStatuses[0].restartCount}{"\n"}{end}' | sort
}

check_survivor() {
  [ "$(kubectl -n app-test get secret survivor -o jsonpath='{.metadata.uid} {.metadata.resourceVersion} {.data}')" = "$1" ] \
    || die "$2 changed the Secret"
}

# ---------------------------------------------------------------------------
# Step: API-key auth
# ---------------------------------------------------------------------------
# Points the operator at an account: set_credentials <email> [<client id> <client secret>]
set_credentials() {
  local extra=()
  [ $# -eq 1 ] || extra=(--from-literal=VAULTWARDEN_CLIENT_ID="$2" --from-literal=VAULTWARDEN_CLIENT_SECRET="$3")
  kubectl -n vwo create secret generic vaultwarden-operator-credentials \
    --from-literal=VAULTWARDEN_URL="https://vaultwarden.vw.svc.cluster.local" \
    --from-literal=VAULTWARDEN_EMAIL="$1" \
    --from-literal=VAULTWARDEN_PASSWORD="$TEST_PASSWORD" \
    "${extra[@]}" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null

  helm upgrade vwo "$ROOT_DIR/charts/vaultwarden-operator" --namespace vwo --reuse-values \
    --set vault.organizationId="$(cat "$WORKDIR/organization")" >/dev/null
  # Another email needs a restart.
  log "Restarting operator to pick up the credentials Secret"
  kubectl -n vwo rollout restart deployment/vwo-vaultwarden-operator >/dev/null
  kubectl -n vwo rollout status deployment/vwo-vaultwarden-operator --timeout=120s >/dev/null
}

# Fetches an API key for the account and waits until the operator has logged in with it.
switch_to_api_key() {
  local api_key_json client_id client_secret
  api_key_json="$(node "$E2E_DIR/get-api-key.js" "https://127.0.0.1:${VW_PORT}" "$1" "$TEST_PASSWORD")"
  client_id="$(echo "$api_key_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["clientId"])')"
  client_secret="$(echo "$api_key_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["clientSecret"])')"
  [ -n "$client_id" ] && [ -n "$client_secret" ] || die "failed to obtain an API key for $1"

  log "Adding VAULTWARDEN_CLIENT_ID/CLIENT_SECRET to the credentials Secret"
  set_credentials "$1" "$client_id" "$client_secret"

  log "Waiting for the operator to authenticate over the API-key grant and become ready"
  local holder=""
  local vault_ready=false
  for _ in $(seq 1 30); do
    holder="$(kubectl -n vwo get lease vaultwarden-operator-leader -o jsonpath='{.spec.holderIdentity}' 2>/dev/null || true)"
    if [ -n "$holder" ] && [ "$(kubectl -n vwo logs "$holder" 2>/dev/null | grep -c -e "using API-key" -e "vault client ready")" = 2 ]; then
      vault_ready=true
      break
    fi
    sleep 2
  done
  [ "$vault_ready" = true ] || die "operator did not authenticate/become ready after switching to API-key auth (holder: $holder)"
  # main.rs's initialize_vault_client() propagates auth failures via `?`, which
  # exits the process -- so a wrong client_id/secret shows up as CrashLoopBackOff,
  # not a hang. Confirm that didn't happen.
  local restarts
  restarts="$(kubectl -n vwo get pod "$holder" -o jsonpath='{.status.containerStatuses[0].restartCount}')"
  [ "$restarts" = "0" ] || die "operator pod restarted $restarts time(s) after switching to API-key auth (likely auth failure)"
}

step_verify_api_key_auth() {
  [ "$SKIP_API_KEY" = true ] && { warn "Skipping API-key auth test (--skip-api-key)"; return; }
  log "Fetching a personal API key for the test account (drives the web vault UI)"
  # `bw` has no non-interactive command for this -- same constraint as
  # register.js -- so it's scraped from the web vault's Settings > Security >
  # Keys > "View API key" flow via get-api-key.js.
  switch_to_api_key "$TEST_EMAIL"

  log "Confirming that a new resource syncs over API-key auth"
  kubectl apply -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata: { name: over-api-key, namespace: app-test }
spec: { data: [{ key: password, secretName: test-secret }] }
EOF
  wait_secret_value over-api-key password "rotated-value-456"
  log "API-key auth OK: operator authenticated via VAULTWARDEN_CLIENT_ID/CLIENT_SECRET and reconciled"
}

# ---------------------------------------------------------------------------
# Step: an account with V2 encryption
# ---------------------------------------------------------------------------
# The account gets items with the same names as the first one, so the existing CRs pick up
# its values. The operator stays on it for the steps that follow.
step_verify_v2_account() {
  log "Creating an account with V2 encryption"
  seed_account "$V2_EMAIL"
  bw_item app-test <<<'{"type":1,"name":"test-secret","notes":"v2-notes","login":{"username":"v2-user","password":"v2-password","uris":[]},"fields":[{"name":"TOKEN","value":"v2-token","type":1}]}'

  # Make sure this tests what it says: otherwise a change in the web vault or in the
  # server's defaults could silently turn this into another V1 account.
  local private_key
  kubectl -n vw cp "$(kubectl -n vw get pod -l app=vaultwarden -o jsonpath='{.items[0].metadata.name}')":/data "$WORKDIR/vw-data" >/dev/null
  private_key="$(python3 - "$WORKDIR/vw-data/db.sqlite3" "$V2_EMAIL" <<'PYEOF'
import sqlite3, sys
print(sqlite3.connect(sys.argv[1]).execute("SELECT private_key FROM users WHERE email = ?", sys.argv[2:]).fetchone()[0])
PYEOF
)"
  [[ "$private_key" == 7.* ]] || die "the new account does not use V2 encryption"

  log "Logging in to the V2 account with its password"
  set_credentials "$V2_EMAIL"
  wait_secret_value test-secret password "v2-password"
  wait_secret_value test-secret field_username "v2-user"

  if [ "$SKIP_API_KEY" = true ]; then
    warn "Skipping API-key login of the V2 account (--skip-api-key)"
  else
    switch_to_api_key "$V2_EMAIL"
  fi
  # A new CR, so its Secret can only come from the current login.
  kubectl apply -n app-test -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata:
  name: v2-sources
  namespace: app-test
spec:
  data:
    - key: notes
      secretName: test-secret
      field: notes
    - key: token
      secretName: test-secret
      customField: TOKEN
EOF
  wait_secret_value v2-sources notes "v2-notes"
  wait_secret_value v2-sources token "v2-token"
  log "V2 encryption OK (notes and custom fields)"
}

# ---------------------------------------------------------------------------
# Step: the operator works in listed namespaces only
# ---------------------------------------------------------------------------
# list_namespaces <names separated by commas>
list_namespaces() {
  helm upgrade vwo "$ROOT_DIR/charts/vaultwarden-operator" --namespace vwo --reuse-values \
    --set scope.mode=Namespaced --set "scope.namespaces={$1}" >/dev/null
  kubectl -n vwo rollout status deployment/vwo-vaultwarden-operator --timeout=120s >/dev/null
}

# Kubernetes itself must refuse it; any other error is no proof.
refused() {
  local out
  out="$(as_operator "$@" 2>&1)" && die "the operator may: $*"
  grep -qi forbidden <<<"$out" || die "expected a refusal of '$*', got: $out"
}

last_sync() { kubectl -n "$1" get vaultwardensecret listed -o jsonpath='{.status.lastSyncTime}'; }

as_operator() { kubectl "$@" --as=system:serviceaccount:vwo:vwo-vaultwarden-operator; }

step_verify_listed_namespaces() {
  log "Verifying that the operator works in listed namespaces only"
  local ns uid synced
  kubectl create namespace other-app --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl -n other-app delete vaultwardensecrets --all --timeout=30s >/dev/null
  bw_item app-test <<<'{"type":1,"name":"listed-secret","login":{"username":"l","password":"listed-app-test","uris":[]},"fields":[]}'
  bw_item other-app <<<'{"type":1,"name":"listed-secret","login":{"username":"l","password":"listed-other-app","uris":[]},"fields":[]}'
  list_namespaces app-test

  # The first has the finalizer of an earlier version, which only an operator could remove.
  for ns in app-test other-app; do
    kubectl apply -f - >/dev/null <<EOF
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata: {name: listed, namespace: $ns, finalizers: [secrets.vaultwarden.io/finalizer]}
spec: {syncInterval: 10s, data: [{key: password, secretName: listed-secret}]}
EOF
  done
  for _ in $(seq 1 60); do
    [ "$(kubectl -n app-test get secret listed -o jsonpath='{.data.password}' 2>/dev/null | base64 -d)" = listed-app-test ] && break
    sleep 1
  done
  [ "$(kubectl -n app-test get secret listed -o jsonpath='{.data.password}' | base64 -d)" = listed-app-test ] \
    || die "the listed namespace did not sync"

  as_operator -n app-test get secret listed >/dev/null || die "the operator may not read Secrets in a listed namespace"
  for ns in "-n other-app" "-n vwo" "-n kube-system" "-A"; do
    # shellcheck disable=SC2086
    refused get secrets $ns
  done
  refused -n other-app create secret generic planted
  refused -n other-app get vaultwardensecrets
  sleep 15
  [ -z "$(kubectl -n other-app get vaultwardensecret listed -o jsonpath='{.status}')" ] || die "a namespace that is not listed was synced"
  kubectl -n other-app get secret listed >/dev/null 2>&1 && die "a namespace that is not listed got a Secret"

  log "Adding a namespace; one without rights must not stop the others"
  kubectl create namespace no-rights --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  list_namespaces app-test,no-rights,other-app
  wait_ready_in other-app listed
  [ -z "$(kubectl -n other-app get vaultwardensecret listed -o jsonpath='{.metadata.finalizers}')" ] || die "the old finalizer is still there"
  kubectl -n no-rights delete rolebinding vwo-vaultwarden-operator >/dev/null
  kubectl -n vwo rollout restart deployment/vwo-vaultwarden-operator >/dev/null
  kubectl -n vwo rollout status deployment/vwo-vaultwarden-operator --timeout=120s >/dev/null
  for ns in app-test other-app; do
    kubectl -n "$ns" delete secret listed >/dev/null
    for _ in $(seq 1 60); do kubectl -n "$ns" get secret listed >/dev/null 2>&1 && break; sleep 1; done
    kubectl -n "$ns" get secret listed >/dev/null || die "$ns stopped because of a namespace without rights"
  done
  grep -q "cannot work in this namespace yet" <<<"$(kubectl -n vwo logs -l app.kubernetes.io/instance=vwo --tail=-1)" \
    || die "the log does not name the namespace without rights"
  kubectl -n no-rights create -f - >/dev/null <<'EOF'
apiVersion: secrets.vaultwarden.io/v1
kind: VaultwardenSecret
metadata: {name: listed}
spec: {data: [{key: password, secretName: listed-secret}]}
EOF
  kubectl -n no-rights create rolebinding vwo-vaultwarden-operator \
    --clusterrole=vwo-vaultwarden-operator --serviceaccount=vwo:vwo-vaultwarden-operator >/dev/null
  # It has no collection, so an error in its status shows that the operator works there.
  for _ in $(seq 1 60); do [ -z "$(kubectl -n no-rights get vaultwardensecret listed -o jsonpath='{.status}')" ] || break; sleep 1; done
  [ -n "$(kubectl -n no-rights get vaultwardensecret listed -o jsonpath='{.status}')" ] \
    || die "a namespace is not picked up when its rights come back"

  log "Removing a namespace"
  uid="$(kubectl -n other-app get secret listed -o jsonpath='{.metadata.uid}')"
  list_namespaces app-test
  synced="$(last_sync other-app)"
  sleep 15
  [ "$(last_sync other-app)" = "$synced" ] || die "a removed namespace is still synced"
  [ "$(kubectl -n other-app get secret listed -o jsonpath='{.metadata.uid}')" = "$uid" ] || die "the Secret of a removed namespace changed"
  refused -n other-app get secrets
  kubectl -n other-app delete vaultwardensecret listed --timeout=20s >/dev/null || die "a resource in a removed namespace cannot be deleted"
  for _ in $(seq 1 60); do kubectl -n other-app get secret listed >/dev/null 2>&1 || break; sleep 1; done
  kubectl -n other-app get secret listed >/dev/null 2>&1 && die "the Secret outlived its resource"

  log "An empty list syncs nothing and keeps running"
  helm upgrade vwo "$ROOT_DIR/charts/vaultwarden-operator" --namespace vwo --reuse-values --set-json 'scope.namespaces=[]' >/dev/null
  kubectl -n vwo rollout status deployment/vwo-vaultwarden-operator --timeout=120s >/dev/null
  refused -n app-test get secrets
  synced="$(last_sync app-test)"
  sleep 15
  [ "$(last_sync app-test)" = "$synced" ] || die "an empty list still syncs"
  [ "$(kubectl -n vwo get pods -l app.kubernetes.io/instance=vwo -o jsonpath='{.items[*].status.containerStatuses[0].restartCount}' | tr -d ' 0')" = "" ] \
    || die "the operator restarts with an empty list"
  log "listed namespaces OK"
}

wait_ready_in() {
  for _ in $(seq 1 90); do
    [ "$(kubectl -n "$1" get vaultwardensecret "$2" -o jsonpath='{.status.ready}')" = true ] && return
    sleep 1
  done
  die "$1/$2 did not become ready: $(kubectl -n "$1" get vaultwardensecret "$2" -o jsonpath='{.status}')"
}

# ---------------------------------------------------------------------------
# Step: negative RBAC test (silent-stall symptom)
# ---------------------------------------------------------------------------
step_verify_rbac_gap() {
  [ "$SKIP_RBAC_NEGATIVE" = true ] && { warn "Skipping RBAC-gap negative test (--skip-rbac-negative)"; return; }
  log "Verifying the RBAC-gap failure mode (leases permission missing)"

  kubectl create namespace vwo-norbac --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl -n vwo-norbac create secret generic vaultwarden-operator-credentials \
    --from-literal=VAULTWARDEN_URL="https://vaultwarden.vw.svc.cluster.local" \
    --from-literal=VAULTWARDEN_EMAIL="$TEST_EMAIL" \
    --from-literal=VAULTWARDEN_PASSWORD="$TEST_PASSWORD" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null

  local rendered="$WORKDIR/vwo-norbac.yaml"
  helm template vwo-norbac "$ROOT_DIR/charts/vaultwarden-operator" \
    --namespace vwo-norbac \
    --set image.repository="${IMAGE_TAG%%:*}" \
    --set image.tag="${IMAGE_TAG##*:}" \
    --set image.pullPolicy=IfNotPresent \
    --set vault.organizationId="$(cat "$WORKDIR/organization")" \
    --set replicaCount=1 \
    --set networkPolicy.enabled=false \
    --set installCRDs=false \
    >"$rendered"

  python3 - "$rendered" <<'PYEOF'
import sys
path = sys.argv[1]
docs = open(path).read().split("\n---\n")
kept = [d for d in docs if not ("kind: RoleBinding" in d and "-leader" in d)]
if len(docs) - len(kept) != 1:
    sys.exit(f"expected to drop exactly 1 leader RoleBinding, dropped {len(docs) - len(kept)}")
open(path, "w").write("\n---\n".join(kept))
PYEOF

  kubectl apply -f "$rendered" >/dev/null
  kubectl -n vwo-norbac wait --for=condition=Ready pod -l app.kubernetes.io/instance=vwo-norbac --timeout=60s

  sleep 10
  local logs
  logs="$(kubectl -n vwo-norbac logs deployment/vwo-norbac-vaultwarden-operator --tail=10)"
  grep -q "Forbidden" <<<"$logs" || die "expected Forbidden lease errors, got:
$logs"
  grep -q "running as leader" <<<"$logs" && die "operator became leader despite missing RBAC (test invalid)"
  log "RBAC-gap symptom reproduced: pod is Ready but stuck retrying (Forbidden), never reconciles"

  kubectl delete namespace vwo-norbac --wait=false >/dev/null
}

main() {
  step_prereqs
  step_cargo_checks
  step_cluster_and_image
  step_vaultwarden
  step_upgrade_vaultwarden
  step_deploy_operator
  step_verify_happy_path
  step_verify_legacy_migration
  step_verify_v1alpha1_api
  step_verify_isolation
  step_verify_status_error_clears
  step_verify_monitoring
  step_verify_network_policy
  step_verify_refresh_on_miss
  step_verify_force_sync
  step_verify_sources_and_ownership
  step_verify_target
  step_verify_failover
  step_verify_failures
  step_verify_api_key_auth
  step_verify_v2_account
  step_verify_listed_namespaces
  step_verify_rbac_gap
  log "All e2e checks passed."
}

main
