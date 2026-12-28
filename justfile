set shell := ["bash", "-euo", "pipefail", "-c"]

chart := "charts/vaultwarden-operator"
values := chart / "ci/test-values.yaml"

_default:
    @just --list

# Test the program, and that the CRD file is up to date
test:
    cargo test --locked
    cargo run --quiet --locked --bin crdgen | diff - config/crd/vaultwardensecret.yaml

# Check the code, the scripts and the workflows
lint:
    cargo fmt --all --check
    cargo clippy --locked --all-targets -- -D warnings
    shellcheck scripts/e2e-test.sh
    actionlint
    zizmor --offline .github

# Look for known vulnerabilities in the dependencies; accepted ones are in .cargo/audit.toml
vuln:
    cargo audit

# Check the chart, and what it makes, against the schemas of Kubernetes
chart:
    helm lint --strict {{ chart }} --values {{ values }}
    helm template operator {{ chart }} --values {{ values }} | kubeconform -strict -summary -skip CustomResourceDefinition -kubernetes-version 1.34.0 -schema-location 'https://raw.githubusercontent.com/yannh/kubernetes-json-schema/d1c4696e4196b30341bd6831f1eaead0585ce936/{{ '{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}/{{.ResourceKind}}{{.KindSuffix}}' }}.json'

# Build the image into the local Docker, for this computer or the given platform
image name platform="":
    docker build --load {{ if platform == "" { "" } else { "--platform " + quote(platform) } }} -t {{ quote(name) }} .

# Look for known vulnerabilities in a local image; fail on a high one that has a fix
scan name:
    grype docker:{{ quote(name) }} --only-fixed --fail-on high
