#!/usr/bin/env bash
# Part 4.2: the Vault side of the rewrap job. Safe to re-run (both writes overwrite).
#
#   vault/setup-rewrap.sh
#
# Creates the policy ledgerly-rewrap (transit/rewrap on ledgerly-kek only) and the Kubernetes auth role
# ledgerly-rewrap, bound to its OWN ServiceAccount (not the app's), in namespace ledgerly, audience vault.
set -euo pipefail
cd "$(dirname "$0")/.."

vault() { kubectl -n vault exec -i vault-0 -- env VAULT_TOKEN=root vault "$@"; }

vault policy write ledgerly-rewrap - < vault/policies/ledgerly-rewrap.hcl

# token_no_default_policy: the job's token carries only ledgerly-rewrap, not Vault's "default" policy.
# token_ttl=15m: short-lived; the app re-logs in before expiry, so long runs still work.
vault write auth/kubernetes/role/ledgerly-rewrap \
    bound_service_account_names=ledgerly-rewrap \
    bound_service_account_namespaces=ledgerly \
    audience=vault \
    token_policies=ledgerly-rewrap \
    token_no_default_policy=true \
    token_ttl=15m

echo "--- policy ledgerly-rewrap"
vault policy read ledgerly-rewrap
echo "--- role ledgerly-rewrap"
vault read auth/kubernetes/role/ledgerly-rewrap \
  | grep -E '^(audience|bound_service_account_names|bound_service_account_namespaces|token_policies|token_no_default_policy|token_ttl) '
