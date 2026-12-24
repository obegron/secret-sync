# secret-sync-controller chart

See the [project README](../../README.md) for how the controller works and [setups](../../docs/setups.md) for complete examples. All values are described in [values.yaml](values.yaml). Unknown keys under `controller` and impossible combinations are rejected at install time.

Render:

```bash
helm template secret-sync-controller \
  ./charts/secret-sync-controller \
  --namespace secret-sync-system
```

RBAC behavior:

- default: renders `ClusterRole` + `ClusterRoleBinding`
- `rbac.namespaced=true` without `controller.sourceNamespace` reads from the release namespace
- source mode renders `Role` + `RoleBinding` in `controller.sourceNamespace` (or the release namespace when unset)
- set `rbac.namespaced=true` to force namespaced RBAC for host-side push deployments that only need to read source secrets in their own namespace

Multiple releases:

- resource names do not include the release name, so set `fullnameOverride` to install more than one release in a cluster

Security context:

- the defaults satisfy the `restricted` Pod Security Standard; override `podSecurityContext` and `securityContext` if your platform assigns its own

Kubeconfig endpoint:

- in `source` mode, the chart can expose `GET /vcluster/v1/kubeconfig`
- set:
  - `controller.kubeconfigSecretName`
  - optionally `controller.kubeconfigSecretKey`
- protect it with:
  - `controller.bridgeTrustIssuers`
  - `controller.bridgeAllowedSubjects`
  - optionally `controller.bridgeAudience`, so tokens issued for other services are rejected; in bridge-backed pull mode the same value makes the chart mount a matching token
