# Setups

Each setup uses the files in [examples](../examples). The Vault, vcluster and remote pull setups are tested in CI with [test/setups.sh](../test/setups.sh).

All commands use the released chart:

```bash
CHART=https://github.com/obegron/secret-sync/releases/download/v0.6.0/secret-sync-controller-0.6.0.tgz
```

## Fan out from Vault

[Vault Secrets Operator](https://developer.hashicorp.com/vault/docs/platform/k8s/vso) reads from Vault with one ServiceAccount and writes to one namespace. This controller copies the Secrets to the namespaces that need them.

- Only one identity logs in to Vault. Creating or recreating a namespace or vcluster does not add another one.
- Vault needs one role and one policy, instead of one for each namespace.
- Rotated values reach the copies within seconds.
- Deleted and recreated namespaces are refilled within about a minute.

1. Create the source namespace, and a Vault role bound to the ServiceAccount `vault-reader` in it:

   ```bash
   kubectl create namespace vault-secrets
   vault write auth/kubernetes/role/shared-reader policies=db audience=vault ttl=1h \
     bound_service_account_names=vault-reader bound_service_account_namespaces=vault-secrets
   ```

2. Apply [vault-secrets-operator.yaml](../examples/vault-secrets-operator.yaml). The important part is that the operator sets the label and the targets on the Secret it creates:

   ```yaml
   destination:
     name: db-credentials
     create: true
     labels:
       obegron.github.io/secret-sync-enabled: "true"
     annotations:
       obegron.github.io/secret-sync-targets: |
         [{"kind":"cluster","namespace":"team-1"},{"kind":"cluster","namespace":"team-2"}]
   ```

3. Install the controller with [vault-values.yaml](../examples/vault-values.yaml), which limits it to that source namespace and to the listed targets:

   ```bash
   helm upgrade --install secret-sync-controller "$CHART" \
     --namespace secret-sync-system --create-namespace -f examples/vault-values.yaml
   ```

Things to know:

- Everyone who can read Secrets in a target namespace can read the copy. Vault policies and audit logs only see the one identity, so Kubernetes RBAC now decides who gets which Secret.
- Workloads that need their own Vault identity, or dynamic credentials per workload, should keep talking to Vault directly.
- How Vault clients are counted and what your license allows depends on your agreement with HashiCorp.
- Any operator that can set labels and annotations on the Secrets it writes works the same way.

## Push into a vcluster

One controller runs next to the vcluster on the host and copies Secrets from the host namespace into it. Nothing has to be installed in the vcluster.

1. Install the vcluster so that its kubeconfig Secret, `vc-team-a`, contains an address that works from inside the host cluster:

   ```bash
   helm upgrade --install team-a vcluster --repo https://charts.loft.sh \
     --namespace team-a --create-namespace \
     --set exportKubeConfig.server=https://team-a.team-a:443
   ```

2. Install the controller with [vcluster-push-values.yaml](../examples/vcluster-push-values.yaml):

   ```bash
   helm upgrade --install secret-sync-team-a "$CHART" --namespace team-a -f examples/vcluster-push-values.yaml
   ```

3. Label and annotate Secrets in the host namespace `team-a`. Target namespaces are namespaces inside the vcluster and must exist there.

When the vcluster is recreated, its kubeconfig Secret changes. The controller restarts with the new one and fills the new vcluster. That takes a few minutes at most, mainly because the kubelet updates mounted Secrets with a delay.

Combined with the Vault setup, let the operator write to `team-a`, or let one controller fan out from `vault-secrets` to the host namespaces. A copy is not a source for other controllers, because it does not carry the `secret-sync-enabled` label.

## Pull from another cluster

The controller runs in the target cluster and reads one namespace of the source cluster through a ServiceAccount that can do nothing else.

1. In the source cluster, create the reader from [remote-reader.yaml](../examples/remote-reader.yaml):

   ```bash
   kubectl create namespace shared
   kubectl -n shared apply -f examples/remote-reader.yaml
   ```

2. Build a kubeconfig for it. Replace the server with an address that the target cluster can reach:

   ```bash
   kubectl -n shared get secret secret-sync-reader-token -o jsonpath='{.data.ca\.crt}' | base64 -d > ca.crt
   kubectl config --kubeconfig reader.kubeconfig set-cluster source \
     --server=https://source.example.com:6443 --certificate-authority=ca.crt --embed-certs
   kubectl config --kubeconfig reader.kubeconfig set-credentials reader \
     --token="$(kubectl -n shared get secret secret-sync-reader-token -o jsonpath='{.data.token}' | base64 -d)"
   kubectl config --kubeconfig reader.kubeconfig set-context source --cluster=source --user=reader
   kubectl config --kubeconfig reader.kubeconfig use-context source
   ```

3. In the target cluster, store the kubeconfig and install the controller with [remote-pull-values.yaml](../examples/remote-pull-values.yaml):

   ```bash
   kubectl create namespace secret-sync-system
   kubectl -n secret-sync-system create secret generic source-kubeconfig --from-file=config=reader.kubeconfig
   helm upgrade --install secret-sync-controller "$CHART" \
     --namespace secret-sync-system -f examples/remote-pull-values.yaml
   ```

Sources only need the `secret-sync-enabled` label. Without a targets annotation they are copied to `controller.targetNamespace`.

## Pull through the source endpoint

Use this when the target cluster must not reach the source cluster's Kubernetes API. A controller in `source` mode serves the enabled Secrets of one namespace over HTTP, and the pulling side authenticates with its own ServiceAccount token.

Source side. The issuer is that of the *target* cluster, and its discovery document must be reachable from here:

```yaml
controller:
  syncMode: source
  sourceNamespace: shared
  bridgeTrustIssuers: https://oidc.target.example.com
  bridgeAllowedSubjects: system:serviceaccount:secret-sync-system:secret-sync-controller
  bridgeAudience: secret-sync
```

Target side:

```yaml
controller:
  syncMode: pull
  sourceProvider: bridge
  sourceNamespace: shared
  targetNamespace: app
  bridgeBaseURL: https://secret-sync.source.example.com
  bridgeAudience: secret-sync
```

The endpoint speaks plain HTTP, so put an ingress with TLS in front of it and expose only the path `/bridge`. If the issuer's discovery document is not reachable, `controller.oidcProxyEnabled` on the target side serves it; map it with `issuer=https://proxy-url` in `bridgeTrustIssuers`. `make integration-test-vcluster-bridge` shows a complete example.
