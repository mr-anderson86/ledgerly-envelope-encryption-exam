#!/usr/bin/env bash
# Unseal the Raft-backed Vault (platform/vault-values-raft.yaml) after a pod or Rancher Desktop restart.
#
#   vault/unseal.sh
#   VAULT_INIT_FILE=/path/to/init.json vault/unseal.sh
#
# Reads the unseal key from the JSON that `vault operator init -format=json` printed, which lives OUTSIDE
# the repo (default ~/.ledgerly-vault-init.json, chmod 600). Lab only: in production nobody keeps the
# unseal key in a file next to the cluster. You use Shamir key holders or auto-unseal via a cloud KMS.
set -euo pipefail

INIT_FILE="${VAULT_INIT_FILE:-$HOME/.ledgerly-vault-init.json}"
NS=vault
POD=vault-0

[ -r "$INIT_FILE" ] || { echo "cannot read $INIT_FILE (run vault operator init first)" >&2; exit 1; }

echo "waiting for $POD to be Running..."
kubectl -n "$NS" wait --for=jsonpath='{.status.phase}'=Running "pod/$POD" --timeout=180s >/dev/null

# `vault status` exits 0 when unsealed, 2 when sealed, 1 on error.
set +e
kubectl -n "$NS" exec "$POD" -- vault status >/dev/null 2>&1
rc=$?
set -e
case "$rc" in
  0) echo "$POD is already unsealed"; exit 0 ;;
  2) ;;
  *) echo "vault status failed on $POD (rc=$rc); is it initialised?" >&2; exit 1 ;;
esac

# Unseal with every key share needed to reach the threshold. The key is passed on stdin, so it never
# shows up in this laptop's process list or shell history.
threshold=$(jq -r '.unseal_threshold' "$INIT_FILE")
for i in $(seq 0 $((threshold - 1))); do
  jq -r ".unseal_keys_b64[$i]" "$INIT_FILE" \
    | kubectl -n "$NS" exec -i "$POD" -- sh -c 'read -r k; vault operator unseal "$k" >/dev/null'
done

kubectl -n "$NS" exec "$POD" -- vault status | grep -E '^(Sealed|Storage Type|HA Mode)'
kubectl -n "$NS" wait --for=condition=Ready "pod/$POD" --timeout=60s
