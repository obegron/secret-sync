# secret-sync-controller

Secret sync controller with three explicit runtime modes:

- `push`: host-cluster source -> host-cluster target namespaces
- `pull`: host-cluster source -> local namespace in the cluster where the agent runs (vcluster pattern)
- `source`: expose selected source Secrets and an optional kubeconfig through authenticated HTTP endpoints

## Quick start

Install the controller (push mode, same cluster):

```bash
helm upgrade --install secret-sync-controller \
  ./charts/secret-sync-controller \
  --namespace secret-sync-system \
  --create-namespace
```

Opt a Secret in and choose where it goes. The target namespace must exist:

```bash
kubectl create namespace shared-runtime
kubectl -n default create secret generic db-credentials --from-literal=password=supersecret
kubectl -n default annotate secret db-credentials \
  'obegron.github.io/secret-sync-targets=[{"kind":"cluster","namespace":"shared-runtime"}]'
kubectl -n default label secret db-credentials obegron.github.io/secret-sync-enabled=true

kubectl -n shared-runtime get secret db-credentials
```

If the copy does not appear, look at the events on the source Secret:

```bash
kubectl -n default get events --field-selector involvedObject.name=db-credentials
```

## Source Secret contract

Required label:

- `obegron.github.io/secret-sync-enabled=true`

Required annotation (`push` mode only):

- `obegron.github.io/secret-sync-targets` (JSON array)

Example target annotation value:

```json
[
  {"kind":"cluster","namespace":"shared-runtime"},
  {"kind":"cluster","namespace":"shared-runtime","name":"db-credentials"}
]
```

`name` is optional. When omitted, target secret name equals source name.

Optional annotation:

- `obegron.github.io/delete-policy=delete|retain` (default from `DEFAULT_DELETE_POLICY`)

## Runtime configuration

- `SYNC_MODE` (`push`, `pull`, or `source`; default `push`)
- `SOURCE_PROVIDER` (`kubernetes` or `bridge`; default `kubernetes`, with `bridge` used by pull mode)
- `HOST_KUBECONFIG` (optional; the target cluster in `push` mode, the source cluster in `pull` and `source` mode)
- `LOCAL_KUBECONFIG` (optional; used instead of the in-cluster config, for running outside a cluster)
- `POD_NAMESPACE` (set by Downward API in manifests/chart)
- `SOURCE_NAMESPACE` (`push`: empty means all namespaces; `pull`: required; `source`: defaults to `POD_NAMESPACE`)
- `TARGET_NAMESPACE` (used by `pull` mode; if unset, defaults to `POD_NAMESPACE`)
- `HOST_API_SERVER` (used by `pull` mode when `HOST_KUBECONFIG` is not set; if empty, falls back to in-cluster host API config)
- `HOST_TOKEN_FILE` (used by `pull` mode, default serviceaccount token path; token is re-read by client-go for rotation)
- `HOST_CA_FILE` (used by `pull` mode, default serviceaccount CA path)
- `DEFAULT_DELETE_POLICY` (`delete` or `retain`, default `delete`)
- `PULL_NAMESPACE_ISOLATION` (`true|false`, default `false`; pull mode only)
- `ALLOWED_SYNC_TARGETS` (optional JSON array allowlist; applies to push targets and pull targets)
- `RESYNC_INTERVAL` (default `10m`, `0` disables; how often all sources are re-checked so changed or deleted targets are restored; bridge-backed pull uses `BRIDGE_POLL_INTERVAL` instead)
- `INSTANCE_ID` (optional; marks copies made by this installation, defaults to the UID of the pod's ServiceAccount; must be unique among installations that write to the same cluster)
- `METRICS_BIND_ADDRESS` (default `:8080`; serves `/healthz`, `/readyz`, `/version`, `/status`, `/metrics`)
- `LOG_VERBOSE` (default `false`; opt-in troubleshooting logs for invalid annotations, blocked targets, policy fallback, and unchanged syncs)
- `LOG_RECONCILE_ACTIONS` (default `false`; logs successful create, update, recreate, and delete actions)
- `BRIDGE_BASE_URL`, `BRIDGE_TOKEN_FILE`, `BRIDGE_CA_FILE`, `BRIDGE_POLL_INTERVAL` (bridge-backed pull configuration)
- `BRIDGE_TRUST_ISSUERS` (comma-separated `issuer` or `issuer=discovery-url` entries trusted by the protected source endpoints)
- `BRIDGE_ALLOWED_SUBJECTS` (comma-separated token subjects; required with `BRIDGE_TRUST_ISSUERS`, `*` allows every subject of the trusted issuers)
- `BRIDGE_AUDIENCE` (recommended in `source` mode; tokens must carry this audience, so tokens issued for other services are rejected)
- `OIDC_PROXY_ENABLED`, `OIDC_PROXY_BASE_URL` (optional Kubernetes OIDC discovery/JWKS proxy)
- `KUBECONFIG_SECRET_NAME`, `KUBECONFIG_SECRET_KEY` (optional protected kubeconfig endpoint in source mode)

## Sync behavior

- Copies secret `type`, `data`, and `immutable`
- Target secret name is same as source name unless the target sets `name`
- Adds managed annotations:
  - `obegron.github.io/managed-by=secret-sync-controller`
  - `obegron.github.io/source=<source-namespace>/<source-name>`
  - `obegron.github.io/checksum=<sha256>`
  - `obegron.github.io/target=<target-namespace>/<target-name>`
  - `obegron.github.io/delete-policy=<effective policy>`
- Adds the label `obegron.github.io/secret-sync-instance=<id>`, which identifies the installation that made the copy
- Existing target secrets are only updated/deleted when owned by this controller and matching source annotation
- Copies are deleted, unless the delete policy is `retain`, when:
  - the source is deleted
  - the `secret-sync-enabled` label is removed or no longer `true`
  - a target is removed from the `secret-sync-targets` annotation
- The same applies to changes made while the controller was down; they are handled at startup
- An invalid or missing required annotation never deletes existing copies
- Immutable targets, and targets whose `type` changed, are deleted and recreated

Limitations:

- Cleanup at startup only covers copies that carry the label of the same installation and whose source is in the watched namespace. It skips copies orphaned before 0.5.0, and copies left behind after reinstalling with a new ServiceAccount or pointing the controller at another cluster. With `HOST_KUBECONFIG` in push mode it also needs permission to list Secrets in all namespaces of the target cluster. This lists all copies with their source:

  ```bash
  kubectl get secrets -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\t"}{.metadata.annotations.obegron\.github\.io/source}{"\n"}{end}' | awk -F'\t' '$2'
  ```

- There is no leader election; run one replica in `push` and `pull` mode

## Runtime modes

- `push`: watches source Secrets and syncs to `kind=cluster` targets only
- Kubernetes-backed push and pull reconciliation uses a rate-limited workqueue, so transient failures are retried; errors that need a config or annotation change are reported once and rechecked on the next change or resync
- `pull`: watches source Secrets and mirrors into local-cluster target namespaces
  - if `secret-sync-targets` annotation is set on source Secret, pull mode uses those `kind=cluster` target namespaces in the local cluster
  - `TARGET_NAMESPACE` remains the fallback when annotation is not set
- `source`: serves enabled Secrets from `SOURCE_NAMESPACE` at `GET /bridge/v1/secrets` and can serve a configured kubeconfig at `GET /vcluster/v1/kubeconfig`

## Security modes

Namespace isolation mode (`PULL_NAMESPACE_ISOLATION=true`):

- intended for pull mode
- scopes source to pod namespace when `SOURCE_NAMESPACE` is unset

Platform mode (`PULL_NAMESPACE_ISOLATION=false`):

- set `SOURCE_NAMESPACE` and/or `ALLOWED_SYNC_TARGETS` to constrain blast radius

## Development

```bash
make help        # list all targets
make check       # formatting, go.mod, vet and unit tests
make helm-lint
make run LOCAL_KUBECONFIG=~/.kube/config
```

`make run` syncs Secrets in the current context of that kubeconfig, so point it at a test cluster.

## Build and release

```bash
make show-version
make set-version VERSION=x.y.z
make docker-build
make docker-push
```

`set-version` updates:

- `VERSION`
- `charts/secret-sync-controller/Chart.yaml` `version`
- `charts/secret-sync-controller/Chart.yaml` `appVersion`

Run container vulnerability scan:

```bash
make scan-image
```

## Local integration test

```bash
make integration-test
make integration-test-pull
make integration-test-vcluster
make integration-test-vcluster-bridge
make integration-test-collision
make integration-down
```

## Deploy

```bash
helm upgrade --install secret-sync-controller \
  ./charts/secret-sync-controller \
  --namespace secret-sync-system \
  --create-namespace
```

## OIDC helper

`cmd/oidc-helper` provides an OIDC discovery/JWKS endpoint in two modes:

- `OIDC_MODE=proxy`: proxies Kubernetes `/.well-known/openid-configuration` and `/openid/v1/jwks`, rewriting `jwks_uri` to `ENVIRONMENT_BASE_URL`.
- `OIDC_MODE=static`: serves static OIDC config/JWKS from file or inline JSON (useful for integration tests without live upstream).

Build/run:

```bash
make build-oidc-helper
make run-oidc-helper
```

## Kubeconfig endpoint

In `source` mode, `secret-sync-controller` can expose the `vcluster` kubeconfig stored in a Secret from the source namespace.

- endpoint: `GET /vcluster/v1/kubeconfig`
- auth: same OIDC trust config used by the protected source endpoints
  - `BRIDGE_TRUST_ISSUERS`
  - `BRIDGE_ALLOWED_SUBJECTS` (required; the kubeconfig usually grants admin access)
  - `BRIDGE_AUDIENCE` (recommended)
- required config:
  - `KUBECONFIG_SECRET_NAME`
- optional config:
  - `KUBECONFIG_SECRET_KEY` default: `config`

Helm values:

```bash
--set-string controller.syncMode=source \
--set-string controller.sourceNamespace=secret-sync-vcluster \
--set-string controller.kubeconfigSecretName=vc-secret-sync-vcluster
```

## Helm-only vcluster integration

`make integration-test-vcluster` is now the default `vcluster` integration flow.

It creates a `vcluster` via the official Helm chart and deploys two host-side `secret-sync-controller` instances in `secret-sync-vcluster`:

- `secret-sync-source`
  - runs in `source` mode
  - exposes `GET /vcluster/v1/kubeconfig`
  - serves the kubeconfig from `vc-<release>`
  - protects access with OIDC/JWT
- `secret-sync-controller`
  - runs in `push` mode
  - reads source secrets from `secret-sync-vcluster`
  - uses the retrieved kubeconfig to push into the `vcluster`

The automated target uses this flow:

- source secret on the host cluster in `secret-sync-vcluster`
- kubeconfig fetched from `secret-sync-source` over the protected endpoint
- target secret pushed into the `vcluster` in `shared-runtime` and `shared-runtime-2`

The bridge-based pull flow is still available separately:

```bash
make integration-test-vcluster-bridge
```

## Manual vcluster test

Start from the working default setup:

```bash
make integration-test-vcluster
```

That target creates:

- the k3d cluster
- the Helm-installed `vcluster`
- the host-side `secret-sync-source` release
- the host-side `secret-sync-controller` push release
- `.tmp/integration/vcluster.kubeconfig`

After that, you can manually test the same push flow the automated target uses.

If you want to reconnect to the `vcluster` manually later, re-export the defaults:

```bash
export VCLUSTER_NAME=secret-sync-vcluster
export VCLUSTER_NAMESPACE=secret-sync-vcluster
export VCLUSTER_CONNECT_PORT=18443
export SOURCE_ENDPOINT_PORT=18082
export VCLUSTER_KUBECONFIG=.tmp/integration/vcluster.kubeconfig
export SOURCE_NAMESPACE=secret-sync-vcluster
export TARGET_NAMESPACE=shared-runtime
```

1. Reconnect to the `vcluster` API without the `vcluster` CLI:

```bash
kubectl -n "$VCLUSTER_NAMESPACE" port-forward service/"$VCLUSTER_NAME" "$VCLUSTER_CONNECT_PORT":443
```

In another shell:

```bash
kubectl -n "$VCLUSTER_NAMESPACE" get secret "vc-$VCLUSTER_NAME" -o jsonpath='{.data.config}' | base64 -d > .tmp/integration/vcluster.raw.kubeconfig
sed -E "s#server: https://[^[:space:]]+#server: https://localhost:$VCLUSTER_CONNECT_PORT#" \
  .tmp/integration/vcluster.raw.kubeconfig > "$VCLUSTER_KUBECONFIG"

KUBECONFIG="$VCLUSTER_KUBECONFIG" kubectl get namespaces
kubectl -n "$SOURCE_NAMESPACE" get pods
```

2. Re-open the protected kubeconfig endpoint:

```bash
kubectl -n "$SOURCE_NAMESPACE" port-forward --address 0.0.0.0 service/secret-sync-source "$SOURCE_ENDPOINT_PORT":8080
```

3. Optional: verify the kubeconfig endpoint works:

```bash
SOURCE_TOKEN=$(kubectl -n "$SOURCE_NAMESPACE" create token secret-sync-source --audience secret-sync)
curl -fsS \
  -H "Authorization: Bearer $SOURCE_TOKEN" \
  "http://127.0.0.1:$SOURCE_ENDPOINT_PORT/vcluster/v1/kubeconfig" > .tmp/integration/vcluster.raw.kubeconfig
```

4. Manual smoke test for host namespace -> `vcluster` push sync:

```bash
kubectl -n "$SOURCE_NAMESPACE" create secret generic app-db-secret \
  --from-literal=username=appuser \
  --from-literal=password=supersecret

kubectl -n "$SOURCE_NAMESPACE" label secret app-db-secret \
  obegron.github.io/secret-sync-enabled=true

kubectl -n "$SOURCE_NAMESPACE" annotate secret app-db-secret \
  obegron.github.io/secret-sync-targets="[{\"kind\":\"cluster\",\"namespace\":\"$TARGET_NAMESPACE\"}]" \
  obegron.github.io/delete-policy=delete

kubectl -n "$SOURCE_NAMESPACE" get secret app-db-secret
KUBECONFIG="$VCLUSTER_KUBECONFIG" kubectl -n "$TARGET_NAMESPACE" get secret app-db-secret -o yaml
kubectl -n "$SOURCE_NAMESPACE" get events --field-selector involvedObject.name=app-db-secret
```

Useful checks:

```bash
kubectl -n "$SOURCE_NAMESPACE" get pods
kubectl -n "$SOURCE_NAMESPACE" logs deploy/secret-sync-source
kubectl -n "$SOURCE_NAMESPACE" logs deploy/secret-sync-controller
curl -fsS "http://127.0.0.1:$SOURCE_ENDPOINT_PORT/status"
KUBECONFIG="$VCLUSTER_KUBECONFIG" kubectl -n "$TARGET_NAMESPACE" get secrets
```

Optional logging flags while troubleshooting:

```bash
--set-string controller.logReconcileActions=true
--set-string controller.logVerbose=true
```

## License

Apache License 2.0. See `LICENSE`.
