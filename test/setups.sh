#!/usr/bin/env bash
# Tests the setups documented in docs/setups.md with the files in examples/.
# Usage: test/setups.sh vault|vcluster
# Uses its own k3d cluster and kubeconfig; set KEEP=1 to keep the cluster.
set -euo pipefail
cd "$(dirname "$0")/.."

setup=${1:?usage: test/setups.sh vault|vcluster}
cluster="secret-sync-${setup}"
image=secret-sync-controller:setups
chart=charts/secret-sync-controller
image_args=(--set image.repository="${image%:*}" --set image.tag="${image#*:}")
vault_image=hashicorp/vault:2.2
tmp=$(mktemp -d)
export KUBECONFIG="$tmp/kubeconfig"
forward_pid=

cleanup() {
  status=$?
  [ -z "$forward_pid" ] || kill "$forward_pid" 2>/dev/null || true
  if [ "$status" -ne 0 ]; then
    kubectl get pods -A || true
    kubectl logs -A -l app=secret-sync-controller --tail=30 --prefix || true
    kubectl logs -A -l app=secret-sync-team-a --tail=30 --prefix || true
  fi
  [ -n "${KEEP:-}" ] || k3d cluster delete "$cluster" >/dev/null 2>&1 || true
  rm -rf "$tmp"
  exit "$status"
}
trap cleanup EXIT

wait_for() { # description, seconds, command...
  local what=$1 limit=$2 start=$SECONDS
  shift 2
  until "$@" >/dev/null 2>&1; do
    if ((SECONDS - start >= limit)); then
      echo "FAIL: $what (gave up after ${limit}s)"
      return 1
    fi
    sleep 1
  done
  echo "ok: $what ($((SECONDS - start))s)"
}

copy_is() { # kubeconfig, namespace, secret, key, value
  [ "$(kubectl --kubeconfig "$1" -n "$2" get secret "$3" -o jsonpath="{.data.$4}" | base64 -d)" = "$5" ]
}
missing() { ! kubectl -n "$1" get secret "$2"; }

create_cluster() {
  docker build -q -t "$image" .
  k3d cluster create "$cluster" ${K3S_IMAGE:+--image "$K3S_IMAGE"} \
    --k3s-arg '--disable=traefik@server:0' --k3s-arg '--disable=metrics-server@server:0' \
    --kubeconfig-update-default=false --wait --timeout 180s
  k3d kubeconfig get "$cluster" >"$KUBECONFIG"
  chmod 600 "$KUBECONFIG"
  k3d image import -c "$cluster" "$image"
}

test_vault() {
  for namespace in vault vault-secrets team-1 team-2; do kubectl create namespace "$namespace"; done

  # A throwaway Vault in dev mode with Kubernetes auth.
  kubectl -n vault create serviceaccount vault
  kubectl create clusterrolebinding vault-token-review --clusterrole=system:auth-delegator --serviceaccount=vault:vault
  kubectl -n vault run vault --image="$vault_image" --port=8200 --expose \
    --overrides='{"spec":{"serviceAccountName":"vault"}}' \
    --env=VAULT_ADDR=http://127.0.0.1:8200 --env=VAULT_TOKEN=root \
    -- server -dev -dev-root-token-id=root -dev-listen-address=0.0.0.0:8200
  kubectl -n vault wait --for=condition=Ready pod/vault --timeout=120s
  vault() { kubectl -n vault exec -i vault -- vault "$@"; }
  wait_for "vault is up" 60 vault status
  vault auth enable kubernetes
  vault write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc
  echo 'path "secret/data/db" { capabilities = ["read"] }' | vault policy write db -
  vault write auth/kubernetes/role/shared-reader policies=db audience=vault ttl=1h \
    bound_service_account_names=vault-reader bound_service_account_namespaces=vault-secrets
  vault kv put -mount=secret db password=one

  helm upgrade --install vault-secrets-operator vault-secrets-operator \
    --repo https://helm.releases.hashicorp.com \
    --namespace vault-secrets-operator --create-namespace \
    --set defaultVaultConnection.enabled=true \
    --set defaultVaultConnection.address=http://vault.vault:8200 --wait --timeout 4m >/dev/null
  kubectl apply -f examples/vault-secrets-operator.yaml
  helm upgrade --install secret-sync-controller "$chart" \
    --namespace secret-sync-system --create-namespace \
    -f examples/vault-values.yaml "${image_args[@]}" --wait --timeout 2m >/dev/null

  wait_for "copy in team-1" 60 copy_is "$KUBECONFIG" team-1 db-credentials password one
  wait_for "copy in team-2" 60 copy_is "$KUBECONFIG" team-2 db-credentials password one
  vault kv put -mount=secret db password=two
  wait_for "rotation reaches team-1" 60 copy_is "$KUBECONFIG" team-1 db-credentials password two

  kubectl delete namespace team-2 --timeout=60s
  kubectl create namespace team-2
  wait_for "recreated namespace is refilled" 90 copy_is "$KUBECONFIG" team-2 db-credentials password two

  kubectl -n vault-secrets patch vaultstaticsecret db-credentials --type merge -p \
    '{"spec":{"destination":{"annotations":{"obegron.github.io/secret-sync-targets":"[{\"kind\":\"cluster\",\"namespace\":\"team-1\"}]"}}}}'
  wait_for "copy is removed from a dropped target" 60 missing team-2 db-credentials

  identities=$(vault list -format=json identity/entity/id | grep -c '"')
  [ "$identities" -eq 1 ] || { echo "FAIL: expected 1 Vault identity, got $identities"; return 1; }
  echo "ok: one Vault identity in use"
}

install_vcluster() {
  helm upgrade --install team-a vcluster --repo https://charts.loft.sh \
    --namespace team-a --create-namespace \
    --set exportKubeConfig.server=https://team-a.team-a:443 --wait --timeout 5m >/dev/null
  wait_for "vcluster kubeconfig" 60 kubectl -n team-a get secret vc-team-a
  [ -z "$forward_pid" ] || kill "$forward_pid" 2>/dev/null || true
  kubectl -n team-a get secret vc-team-a -o jsonpath='{.data.config}' | base64 -d |
    sed 's#server: .*#server: https://localhost:28443#' >"$tmp/vcluster"
  kubectl -n team-a port-forward service/team-a 28443:443 >/dev/null 2>&1 &
  forward_pid=$!
  wait_for "vcluster API" 60 kubectl --kubeconfig "$tmp/vcluster" get namespaces
}

test_vcluster() {
  local reader="$tmp/reader" config
  install_vcluster
  kubectl --kubeconfig "$tmp/vcluster" create namespace app

  echo "== host pushes into the vcluster"
  helm upgrade --install secret-sync-team-a "$chart" --namespace team-a \
    -f examples/vcluster-push-values.yaml "${image_args[@]}" --wait --timeout 2m >/dev/null
  kubectl -n team-a create secret generic db --from-literal=password=one
  kubectl -n team-a annotate secret db 'obegron.github.io/secret-sync-targets=[{"kind":"cluster","namespace":"app"}]'
  kubectl -n team-a label secret db obegron.github.io/secret-sync-enabled=true
  wait_for "copy in the vcluster" 60 copy_is "$tmp/vcluster" app db password one

  echo "== the vcluster pulls from the host"
  kubectl create namespace shared
  kubectl -n shared apply -f examples/remote-reader.yaml
  wait_for "reader token" 30 sh -c 'kubectl -n shared get secret secret-sync-reader-token -o jsonpath="{.data.token}" | grep -q .'
  kubectl -n shared get secret secret-sync-reader-token -o jsonpath='{.data.ca\.crt}' | base64 -d >"$tmp/ca.crt"
  config=(kubectl config --kubeconfig "$reader")
  "${config[@]}" set-cluster source --embed-certs --certificate-authority="$tmp/ca.crt" \
    --server="https://$(kubectl get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}'):6443"
  "${config[@]}" set-credentials reader \
    --token="$(kubectl -n shared get secret secret-sync-reader-token -o jsonpath='{.data.token}' | base64 -d)" >/dev/null
  "${config[@]}" set-context source --cluster=source --user=reader
  "${config[@]}" use-context source
  kubectl --kubeconfig "$tmp/vcluster" create namespace secret-sync-system
  kubectl --kubeconfig "$tmp/vcluster" -n secret-sync-system create secret generic source-kubeconfig --from-file=config="$reader"
  helm --kubeconfig "$tmp/vcluster" upgrade --install secret-sync-controller "$chart" \
    --namespace secret-sync-system -f examples/remote-pull-values.yaml "${image_args[@]}" --wait --timeout 2m >/dev/null
  kubectl -n shared create secret generic api --from-literal=key=value
  kubectl -n shared label secret api obegron.github.io/secret-sync-enabled=true
  wait_for "copy pulled from the host" 60 copy_is "$tmp/vcluster" app api key value

  echo "== recreate the vcluster"
  helm -n team-a uninstall team-a --wait >/dev/null
  kubectl -n team-a delete pvc --all
  kubectl -n team-a delete secret vc-team-a --ignore-not-found
  install_vcluster
  if kubectl --kubeconfig "$tmp/vcluster" get namespace app >/dev/null 2>&1; then
    echo "FAIL: the vcluster was not recreated"
    return 1
  fi
  kubectl --kubeconfig "$tmp/vcluster" create namespace app
  # Includes the kubelet updating the mounted kubeconfig and the restart.
  wait_for "recreated vcluster is refilled" 300 copy_is "$tmp/vcluster" app db password one
}

case $setup in
  vault | vcluster) ;;
  *) echo "unknown setup: $setup"; exit 2 ;;
esac
create_cluster
"test_$setup"
echo "$setup setup passed"
