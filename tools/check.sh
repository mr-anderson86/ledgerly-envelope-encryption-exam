#!/usr/bin/env bash
# Self-check for the FINAL state of the exam (end of Part 4).
# It is not exhaustive and not the grade - the reviewer also reads your files and ANSWERS.md.
#
#   tools/check.sh
#   BASE_URL=http://localhost:8085 tools/check.sh    # when using port-forward
set -uo pipefail

BASE_URL="${BASE_URL:-http://localhost:30085}"
pass=0; fail=0
# Colour PASS/FAIL only when writing to a terminal, so piped or saved output stays plain.
if [ -t 1 ]; then GREEN=$'\033[32m'; RED=$'\033[31m'; RESET=$'\033[0m'; else GREEN=; RED=; RESET=; fi
ok()   { echo "  ${GREEN}PASS${RESET}  $1"; pass=$((pass + 1)); }
ko()   { echo "  ${RED}FAIL${RESET}  $1"; fail=$((fail + 1)); }
skip() { echo "  SKIP  $1"; }
vault() { kubectl -n vault exec vault-0 -- env VAULT_TOKEN=root vault "$@" 2>/dev/null; }
# Ask the app pod itself (it has Python), so this script needs no jq on your laptop.
app_py() { kubectl -n ledgerly exec deploy/ledgerly-app -c app -- python -c "$1" 2>/dev/null; }

echo "== App"
c=$(curl -s -o /dev/null -m 10 -w '%{http_code}' "$BASE_URL/healthz" || true)
[ "$c" = 200 ] && ok "app reachable at $BASE_URL" || ko "app returned '$c' at $BASE_URL"

mode=$(kubectl -n ledgerly get deploy ledgerly-app \
  -o jsonpath='{.spec.template.spec.containers[0].env[?(@.name=="ENCRYPTION_MODE")].value}' 2>/dev/null)
[ "$mode" = envelope ] && ok "app runs in envelope mode" || ko "app mode is '$mode', expected envelope"

summary=$(app_py '
import json, urllib.request as u
s = json.load(u.urlopen("http://localhost:8080/stats"))
rows = json.load(u.urlopen("http://localhost:8080/customers?limit=500"))
print(s["rows"], s["by_enc"].get("envelope", 0), len(s["by_kek_version"]),
      ",".join(sorted(s["by_kek_version"])) or "-", sum(1 for r in rows if r.get("error")))
')
if [ -n "$summary" ]; then
  read -r total envelope nversions versions errors <<<"$summary"
  [ "$total" -gt 0 ] && [ "$total" = "$envelope" ] && ok "all $total rows are envelope-encrypted" \
    || ko "$envelope of $total rows are envelope-encrypted"
  [ "$nversions" = 1 ] && ok "every DEK is wrapped by the same KEK version ($versions)" \
    || ko "DEKs are wrapped by several KEK versions ($versions): run the rewrap job"
  [ "$errors" = 0 ] && ok "the app decrypts the newest 500 rows without errors" || ko "$errors of the newest 500 rows fail to decrypt"
else
  ko "could not read /stats from the app pod"
fi

if kubectl -n ledgerly get secret ledgerly-data-key >/dev/null 2>&1; then
  ko "Secret ledgerly-data-key still exists (the static key should be gone)"
else
  ok "static key Secret is gone"
fi

# Helm keeps every revision's values in Secrets (owner=helm) next to the app: base64 of gzipped JSON.
leaky=0
for rel in $(kubectl -n ledgerly get secret -l owner=helm,name=ledgerly \
               -o jsonpath='{range .items[*]}{.data.release}{"\n"}{end}' 2>/dev/null); do
  if printf '%s' "$rel" | base64 --decode 2>/dev/null | base64 --decode 2>/dev/null | gunzip 2>/dev/null \
       | grep -q '"staticKey":"[^"]'; then
    leaky=$((leaky + 1))
  fi
done
[ "$leaky" = 0 ] && ok "no Helm release revision still holds the static key" \
  || ko "$leaky Helm release revision(s) in namespace ledgerly still hold the static key"

echo "== Vault"
if kubectl -n vault get pod vault-0 >/dev/null 2>&1; then
  latest=$(vault read -field=latest_version transit/keys/ledgerly-kek)
  minv=$(vault read -field=min_decryption_version transit/keys/ledgerly-kek)
  [ "${latest:-0}" -ge 2 ] && ok "KEK has been rotated (latest_version=$latest)" || ko "KEK latest_version=${latest:-?}, expected >= 2"
  [ -n "$latest" ] && [ "$minv" = "$latest" ] && ok "min_decryption_version=$minv retires older versions" \
    || ko "min_decryption_version=${minv:-?}, expected $latest"
  if [ "${versions:-}" = "v${latest:-x}" ]; then ok "rows use the latest KEK version"; else ko "rows use ${versions:-?}, latest is v${latest:-?}"; fi

  aud=$(vault read -field=audience auth/kubernetes/role/ledgerly-app)
  [ "$aud" = vault ] && ok "role ledgerly-app requires audience 'vault'" || ko "role ledgerly-app audience is '${aud}'"
  app_policy=$(vault policy read ledgerly-app)
  if printf '%s' "$app_policy" | grep -q 'transit/datakey' && ! printf '%s' "$app_policy" | grep -Eq 'rewrap|\*|transit/keys'; then
    ok "policy ledgerly-app: datakey/decrypt only"
  else
    ko "policy ledgerly-app is missing datakey or grants more (rewrap, keys or a wildcard)"
  fi

  rw_sa=$(vault read -field=bound_service_account_names auth/kubernetes/role/ledgerly-rewrap)
  if [ -z "$rw_sa" ]; then
    ko "Vault role ledgerly-rewrap not found"
  elif printf '%s' "$rw_sa" | grep -qw ledgerly-app; then
    ko "role ledgerly-rewrap is bound to the app's ServiceAccount ($rw_sa)"
  else
    ok "role ledgerly-rewrap has its own ServiceAccount ($rw_sa)"
  fi
  rw_policy=$(vault policy read ledgerly-rewrap)
  if printf '%s' "$rw_policy" | grep -q 'transit/rewrap/ledgerly-kek' && ! printf '%s' "$rw_policy" | grep -Eq 'decrypt|datakey|\*'; then
    ok "policy ledgerly-rewrap: rewrap only"
  else
    ko "policy ledgerly-rewrap missing, or grants decrypt, datakey or a wildcard"
  fi
else
  ko "vault-0 not found in namespace vault"
fi

echo "== Intruders (last 40 s of logs)"
for i in intruder-v1 intruder-v2; do
  if kubectl -n intruder get deploy "$i" >/dev/null 2>&1; then
    logs=$(kubectl -n intruder logs "deploy/$i" --since=40s 2>/dev/null)
    if printf '%s' "$logs" | grep -q LEAKED; then
      ko "$i still leaks plaintext: $(printf '%s' "$logs" | grep LEAKED | tail -1)"
    elif printf '%s' "$logs" | grep -q stolen; then
      ok "$i reads rows but gets ciphertext only"
    else
      ko "$i printed nothing useful in 40 s (is it running?)"
    fi
  else
    skip "$i not deployed (kubectl apply -f tools/$i.yaml)"
  fi
done

echo
echo "Result: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
