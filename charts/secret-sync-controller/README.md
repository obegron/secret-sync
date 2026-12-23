# secret-sync-controller chart

Install:

```bash
helm upgrade --install secret-sync-controller \
  ./charts/secret-sync-controller \
  --namespace secret-sync-system \
  --create-namespace
```

Example values override:

```yaml
image:
  repository: docker.io/obegron/secret-sync-controller
  tag: "" # defaults to chart appVersion

controller:
  syncMode: push
  sourceProvider: kubernetes
  kubeconfigSecretName: ""
  kubeconfigSecretKey: config
  hostKubeconfig: ""
  sourceNamespace: tenant-host-ns
  defaultDeletePolicy: delete
  pullNamespaceIsolation: false
  allowedSyncTargets: '[{"kind":"cluster","namespace":"shared-runtime"}]'

extraEnv: []
extraVolumes: []
extraVolumeMounts: []
```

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
