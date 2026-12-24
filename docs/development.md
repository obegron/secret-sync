# Development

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
- the chart URL in `README.md` and `docs/setups.md`

Run container vulnerability scan:

```bash
make scan-image
```

## Releasing

1. `make set-version VERSION=x.y.z`, then merge to `main` with green CI.
2. From that commit: `make docker-push` with a builder that supports attestations, and `make package-chart`.
3. Tag `vx.y.z` and attach `dist/secret-sync-controller-x.y.z.tgz` to the GitHub release. The install commands in the docs use that file.

## Local integration test

```bash
make integration-test
make integration-test-pull
make integration-test-vcluster
make integration-test-vcluster-bridge
make integration-test-collision
make integration-test-fan-out          # documented fan-out setup, own cluster
make integration-test-setups-vcluster  # documented vcluster and remote pull setups, own cluster
make integration-down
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
