# secret-sync-controller

Copies selected Kubernetes Secrets to other namespaces and clusters, and keeps the copies up to date.

Typical uses:

- **Fan out Secrets from a central secret store.** A secret operator writes to one namespace with one identity, and this controller copies the Secrets to the namespaces that need them. See [Fan out from one namespace](docs/setups.md#fan-out-from-one-namespace).
- **Give a vcluster its Secrets.** The host pushes into the vcluster, or the vcluster pulls. When a vcluster is recreated, its Secrets come back without another login to the secret store. See [Push into a vcluster](docs/setups.md#push-into-a-vcluster).
- **Share a Secret between namespaces**, such as a registry credential or a wildcard certificate.

| Mode | Runs in | Reads from | Writes to |
| --- | --- | --- | --- |
| `push` (default) | source cluster | its own cluster | its own cluster, or the one in `HOST_KUBECONFIG` |
| `pull` | target cluster | the cluster in `HOST_KUBECONFIG`, or a `source` endpoint | its own cluster |
| `source` | source cluster | its own cluster | nothing; serves Secrets over HTTP to `pull` controllers |

## Quick start

```bash
helm upgrade --install secret-sync-controller \
  https://github.com/obegron/secret-sync/releases/download/v0.6.0/secret-sync-controller-0.6.0.tgz \
  --namespace secret-sync-system \
  --create-namespace \
  --set-json 'controller.allowedSyncTargets="[{\"kind\":\"cluster\",\"namespace\":\"shared-runtime\"}]"'
```

`allowedSyncTargets` lists the only namespaces that may be written. See [Security](#security) before leaving it out.

Opt a Secret in and choose where it goes:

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

More setups, including fan-out, vclusters and remote clusters: [docs/setups.md](docs/setups.md).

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
- Copies that are deleted or edited by others, including through a deleted namespace or a recreated cluster, are restored as soon as the namespace exists
- An invalid or missing required annotation never deletes existing copies
- Immutable targets, and targets whose `type` changed, are deleted and recreated

Limitations:

- Cleanup at startup only covers copies that carry the label of the same installation and whose source is in the watched namespace. It skips copies orphaned before 0.5.0, and copies left behind after reinstalling with a new ServiceAccount or pointing the controller at another cluster. With `HOST_KUBECONFIG` in push mode it also needs permission to list Secrets in all namespaces of the target cluster, and to watch them for repairing copies right away. This lists all copies with their source:

  ```bash
  kubectl get secrets -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\t"}{.metadata.annotations.obegron\.github\.io/source}{"\n"}{end}' | awk -F'\t' '$2'
  ```

- There is no leader election; run one replica in `push` and `pull` mode

## Security

- **Set `ALLOWED_SYNC_TARGETS` in push mode.** The controller writes with its own permissions, not those of the person who annotated the Secret. Without the list, anyone who can edit Secrets in a source namespace can create Secrets in every namespace except `kube-*`. Existing Secrets that the controller did not create are never overwritten.
- **Set `SOURCE_NAMESPACE`** when all sources live in one namespace. The rest of the cluster is then not watched.
- **`kube-*` namespaces are blocked** as targets unless they are listed in `ALLOWED_SYNC_TARGETS`, or are the configured `TARGET_NAMESPACE` in pull mode.
- **The default ClusterRole can read and write all Secrets.** With `rbac.namespaced=true` the controller only reads one namespace, which is enough when it pushes to another cluster.
- **The source endpoints serve every enabled Secret** in `SOURCE_NAMESPACE` to every allowed subject. Set `BRIDGE_ALLOWED_SUBJECTS` and `BRIDGE_AUDIENCE`, and put TLS in front of them: the controller itself speaks plain HTTP.
- `PULL_NAMESPACE_ISOLATION=true` limits pull mode to the pod's own namespace.

## Operations

- **Run one replica in push and pull mode.** There is no leader election. While the pod is down, existing copies keep working and changes are picked up at the next start.
- **Failures** appear as events on the source Secret, in the log, and in `secret_sync_failing_sources`. Failed Secrets are retried at most one minute apart. An event for the same problem is repeated every 30 minutes.
- **Credential rotation:** the controller restarts itself when the file behind `HOST_KUBECONFIG`, `HOST_CA_FILE` or `BRIDGE_CA_FILE` changes. Token files are re-read while running.
- **Throughput:** about 1,000 new copies in 30 seconds, using about 20 MB of memory with small Secrets.
- **Uninstalling keeps all copies.** To remove them, delete or unlabel the sources first.
- **Endpoints on port 8080:** `/healthz`, `/readyz`, `/version`, `/status`, `/metrics`. The chart can create a ServiceMonitor with `serviceMonitor.enabled=true`.

Suggested alerts:

```yaml
- alert: SecretSyncFailing
  expr: secret_sync_failing_sources > 0
  for: 15m
- alert: SecretSyncDown
  expr: absent(secret_sync_ready == 1)
  for: 15m
- alert: SecretSyncBridgeUnreachable # bridge-backed pull only
  expr: increase(secret_sync_bridge_poll_error_total[15m]) > 0 and increase(secret_sync_bridge_poll_success_total[15m]) == 0
```

## Configuration reference

The chart has a value for each of these under `controller`; see [values.yaml](charts/secret-sync-controller/values.yaml).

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
- `RESYNC_INTERVAL` (default `10m`, `0` disables; how often all sources are re-checked, as a safety net; bridge-backed pull uses `BRIDGE_POLL_INTERVAL` instead)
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

## Development

See [docs/development.md](docs/development.md).

## License

Apache License 2.0. See `LICENSE`.
