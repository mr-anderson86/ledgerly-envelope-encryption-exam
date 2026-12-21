# Answers (long version)

The answers to review are in [ANSWERS.md](ANSWERS.md). This file has more background and the full command output.

Candidate:
Date:
Time spent:
Hints opened:

## Part 1 - Baseline

**Q1.1**

```
[16:05:24] LEAKED  id=166 Michal Friedman <michal.friedman27@example.com> card=4000 2872 5103 5021
[16:05:34] LEAKED  id=167 Daniel Peretz <daniel.peretz47@example.com> card=4000 4418 2525 1632
```

Intruder v1 went straight to the database. Two things let it in:

1. **Leaked credentials.** The DB password is committed in Git (`chart/ledgerly/values.yaml`), and it is the
   app's own account, which the postgres image creates as a superuser (`rolsuper=t`).
2. **Network reachability.** There is no NetworkPolicy in `ledgerly`, so a pod in any namespace can connect to
   `ledgerly-postgres.ledgerly:5432` over plain cluster DNS.

Because `card_number` was stored as plaintext, reading the row was the same as stealing the card.

**Q1.2**

No. Disk encryption is transparent. The storage layer (for EBS, the AWS host, below the OS) decrypts every block
as the running Postgres reads it, so anything that goes through the running database gets plaintext. Intruder v1
logs in over SQL and sees exactly what the app sees.

- **What it addresses:** someone who gets the raw storage outside the running system. That means a stolen or
  decommissioned disk, cloud staff with access to the hardware, or a copied or leaked snapshot or backup volume.
  The snapshot case only holds while the attacker has no permission on the KMS key. Anyone with `kms:Decrypt`
  can restore the snapshot to a new volume and read it normally.
- **What it doesn't address:** anything that reads through the live system. That includes SQL with valid
  credentials (intruder v1), SQL injection or an app compromise, a shell on the node or pod, a malicious DBA,
  and logical dumps (`pg_dump`) copied elsewhere.

Encryption only helps if it sits above the layer the attacker reaches. Intruder v1 reaches the database, so the
field has to be encrypted before it gets to Postgres.

**Q1.3**

Two controls that would have stopped intruder v1:

1. **NetworkPolicy.** A default-deny ingress policy on the Postgres pods, plus an allow rule for
   `podSelector: app=ledgerly-app` on TCP 5432 only. Intruder v1's connection from namespace `intruder` never
   reaches Postgres. This only works if the cluster enforces NetworkPolicy (see B1).
2. **Rotate the leaked password and manage it as a secret.** Removing it from `values.yaml` alone is not
   enough: it is still in Git history and in the attacker's hands. Change it, then supply the new one from
   secret management (Vault, External Secrets, Sealed Secrets) rather than Git. Better still, use short-lived
   dynamic credentials (Vault's database secrets engine), so a leaked password expires by itself.

Also worth doing: restrict `pg_hba.conf` to the app's source addresses or require client certificates, and stop
using the superuser for the app. Least privilege would not have stopped this theft, but it limits the damage.

**Why encrypt the field anyway:** network and credential controls protect one access path. Field encryption
protects the data itself, wherever it goes:

- **Copies outside the live database:** backups, `pg_dump` files, read replicas, a dev copy of prod. No
  NetworkPolicy follows the data there, but the ciphertext does.
- **People with legitimate DB access:** DBAs, support staff and analytics tools pass every network and
  credential check, but they see ciphertext unless they also have access to the key.
- **Separation of duties:** reading a card takes two independent compromises, the database and the key
  (as long as the key is not stored next to the data, see Part 2).
- **Compliance:** PCI DSS requires card numbers (PANs) to be unreadable wherever they are stored.

## Part 2 - Static key

**Q2.1**

Intruder v1 now gets ciphertext for the newest row:

```
[19:53:31] LEAKED  id=273 Amit Cohen <amit.cohen25@example.com> card=4000 7615 2405 8676
[19:53:41] stolen  id=274 Maya Katz <maya.katz12@example.com> card=wRF8d0SQ83MTnYvQQZ9bo5SMOhZtLwewaHZ6hETPmdIT...  (unreadable)
[19:58:51] stolen  id=280 Yossi Friedman <yossi.friedman64@example.com> card=kQr3GfbIymtAzJOr5DcGOlj+55VT/0jXr4Cc57WOgG/J...  (unreadable)
```

It still logs in and steals the whole row. Name and email stay plaintext (only `card_number` is encrypted), so
this is still a personal-data leak. Only the card is useless without `DATA_KEY`.

The log is misleading, though. The intruder only reads `ORDER BY id DESC LIMIT 1`. `/stats` shows almost nothing
else changed:

```
"mode": "static", "rows": 281, "by_enc": { "none": 272, "static": 9 }
```

and the oldest rows are still plaintext:

```
$ psql -Atc "select id, enc, left(card_number,30) from customers order by id asc limit 2"
1|none|4000 2042 9089 2570
2|none|4000 9473 9767 1014
```

The same query with `ASC` would print `LEAKED` again. About 97% of the cards are still readable.

What this says about switching encryption on in a system that already holds data:

- **It only applies to new writes.** Enabling it is a migration, not a switch. Existing rows need a backfill
  (`reencrypt`, 2.2), and until that is done historical data, usually most of the data, is no better protected.
  The app has to read both formats during the transition, which is why every row records its `enc`.
- **Rolling out takes time.** Row 273 was written as `enc=none` after the static pod was already up. The old pod
  sat in `Terminating` for about 30 s, still writing plaintext. The app runs as PID 1 without a SIGTERM handler,
  so the kernel ignores SIGTERM and the kubelet waits the full grace period before SIGKILL. The backfill must run
  only after every old pod is gone.
- **Rewriting rows does not erase what already leaked.** Plaintext copies remain in backups, `pg_dump` files,
  replicas and the WAL. In the live table, a Postgres `UPDATE` leaves the old row on disk as a dead tuple until
  `VACUUM`. Any card that was ever stored in plaintext should be treated as already compromised.

**2.2 Clean up the old rows (evidence)**

```bash
kubectl -n ledgerly exec deploy/ledgerly-app -- python /app/app.py reencrypt
```

`/stats` right after it ran (the 272 `none` rows from Part 1 are gone):

```json
{
  "mode": "static",
  "rows": 317,
  "by_enc": {
    "static": 317
  },
  "by_kek_version": {},
  "vault_calls_since_start": {}
}
```

A later call, still all static as new rows keep arriving:

```json
{ "mode": "static", "rows": 473, "by_enc": { "static": 473 }, "by_kek_version": {}, "vault_calls_since_start": {} }
```

Found later, in 3.5: "all static" was true by label only. Rows 272, 274 and 276 had been written under an
earlier static key (Helm revision v5), so they could not be decrypted with the current one. `reencrypt` skipped
them because they were already `static`. See Q3.3.

**Q2.2**

```
[20:44:38] looted 8 secrets in 'ledgerly': ['ledgerly-data-key', 'ledgerly-db', 'sh.helm.release.v1.ledgerly.v1', ..., 'sh.helm.release.v1.ledgerly.v6']  keys: ['DATA_KEY', 'POSTGRES_DB', 'POSTGRES_PASSWORD', 'POSTGRES_USER']
[20:44:38] DATA_KEY recovered from Helm release history: ['sh.helm.release.v1.ledgerly.v5', 'sh.helm.release.v1.ledgerly.v6']
[20:44:38] LEAKED  id=326 Eitan Cohen <eitan.cohen21@example.com> card=4000 8164 4127 4309  (decrypted with the stolen DATA_KEY)
```

It needed no leaked password. It listed every Secret in `ledgerly` through the Kubernetes API, took the DB
credentials and the static key from them, read the newest row from Postgres and decrypted it locally. What it
relied on:

| # | Permission / fact | Where it is visible |
|---|---|---|
| 1 | ClusterRole `telemetry-agent` grants `get`, `list` on `secrets`. `list` returns the full `data` of every Secret, not just names. The script only ever calls `list`. | `tools/intruder-v2.yaml`, ClusterRole |
| 2 | It is bound with a **ClusterRoleBinding**, so it applies in every namespace. A RoleBinding would have limited it to `intruder`. | `tools/intruder-v2.yaml`, ClusterRoleBinding |
| 3 | The SA token is mounted automatically at `/var/run/secrets/kubernetes.io/serviceaccount/token` (no `automountServiceAccountToken: false`, unlike intruder v1). | `tools/intruder-v2.yaml`, Deployment `serviceAccountName: telemetry-agent`; script `list_secrets()` |
| 4 | Secrets are only base64-encoded, so reading one is the same as reading the value. | the API response; chart `stringData` |
| 5 | The key lives in the same namespace as the DB password: one permission gives both access to the ciphertext (`ledgerly-db`) and the key (`ledgerly-data-key`). | chart `templates/postgres.yaml`, `templates/data-key.yaml`, app env `secretKeyRef` in `templates/app.yaml` |
| 6 | Helm keeps every revision as a Secret of type `helm.sh/release.v1` in the release namespace (base64 of gzipped JSON). It holds the user-supplied values (`config.encryption.staticKey`) and the rendered manifest (the `ledgerly-data-key` Secret again). Revisions v5 and v6 were installed with `--set encryption.staticKey=...`, so deleting `ledgerly-data-key` alone would not stop the intruder. | log line `DATA_KEY recovered from Helm release history`; `kubectl get secret sh.helm.release.v1.ledgerly.v6 -o jsonpath='{.data.release}' \| base64 -d \| base64 -d \| gunzip \| jq .config` |
| 7 | Nothing restricts network access: from namespace `intruder` it can reach the API server and `ledgerly-postgres.ledgerly:5432`. | no NetworkPolicy in `ledgerly` (same as Q1.1) |

Static encryption moved the secret from the table to a Kubernetes Secret. Whoever can read Secrets in the
namespace can still read every card.

**Q2.3**

**Not encrypted.** Base64 is an encoding with no key; it is only how the API presents `data` in JSON and YAML.
In the datastore the values are raw bytes, plaintext unless encryption at rest is turned on.

**Where k3s stores it.** Upstream Kubernetes uses etcd. Single-server k3s uses SQLite by default, through kine,
at `/var/lib/rancher/k3s/server/db/state.db` (embedded etcd with `--cluster-init`, or an external
MySQL/Postgres/etcd, are options). In this cluster the DB password is in that file in plaintext, and there is no
`k8s:enc:` prefix and no encryption config, so encryption at rest is off:

```
$ rdctl shell sudo ls -la /var/lib/rancher/k3s/server/db/
-rw-r--r--  root  13930496  state.db
-rw-r--r--  root  10810912  state.db-wal
$ rdctl shell sudo grep -c -a "ledgerly-db-pass" /var/lib/rancher/k3s/server/db/state.db
8
```

**Who can read it:**

- anyone with RBAC `get`/`list`/`watch` on `secrets` in that namespace or cluster-wide (cluster-admins,
  `telemetry-agent`)
- anyone who can create pods or workloads in the namespace: they can mount any Secret there and print it
- root on the server node, and anyone with a copy of the datastore (backups, etcd snapshots)
- the kubelet and root on a node running a pod that uses it (it is kept in tmpfs on the node)
- anyone who can `exec` into a pod that consumes it (`env`, `/proc/1/environ`)

**Would encryption at rest have stopped intruder v2? No.** It is configured with an `EncryptionConfiguration`
passed to kube-apiserver (`--encryption-provider-config`, providers `aescbc`, `aesgcm`, `secretbox`, `kms` v2), or
on k3s with `k3s server --secrets-encryption`. The KMS provider is envelope encryption: a DEK encrypts each
object and is wrapped by a KEK in an external KMS. But it only encrypts objects in the datastore. The API server
decrypts them on every read for any caller RBAC allows, and intruder v2 reads through the API with a valid
token, so it would get the same plaintext.

It protects a stolen `state.db` or etcd copy, datastore backups and snapshots, and someone with datastore access
but no API access. With the local providers the key sits in a file on the same control-plane node, so it does
not help against root on that node; KMS fixes that. The fix for intruder v2 is least-privilege RBAC (a
namespaced Role, never `secrets` for a telemetry agent), and not keeping the encryption key in a Kubernetes
Secret at all (Part 3).

**Q2.4**

**Why symmetric.** AES is orders of magnitude faster than asymmetric crypto (GB/s per core with AES-NI, against
about a thousand RSA-2048 private-key operations per second). It has no practical size limit (RSA-2048 OAEP
takes at most about 190 bytes), and it adds little overhead (a 12-byte nonce and a 16-byte tag, against 256
bytes per RSA ciphertext). Asymmetric crypto's real advantage, letting someone encrypt who cannot decrypt, buys
nothing here: the same app both encrypts and decrypts. AES-GCM is also authenticated encryption (AEAD), so a
tampered value fails to decrypt instead of silently decrypting to garbage. Real systems (TLS, PGP, envelope
encryption) are hybrid for the same reason: slow crypto protects a small key, AES encrypts the data.

**Why a nonce must never repeat under the same key.** GCM is counter mode underneath: AES turns `(key, nonce)`
into a keystream, and `ciphertext = plaintext XOR keystream`. With the same key and nonce, two values get the
same keystream, so `C1 XOR C2 = P1 XOR P2` and the key cancels out. Knowing or guessing one plaintext reveals the
other, and card numbers are structured enough to guess. Integrity breaks too: from two messages that share a
nonce an attacker can recover GCM's authentication key (the "forbidden attack") and forge ciphertexts that pass
the tag check for any message under that key.

**How many values per key.** Random 96-bit nonces collide by chance (the birthday bound):
`P(collision) ≈ n² / 2⁹⁷`. A 50% chance comes at about 2⁴⁸ values, which is far too risky. NIST SP 800-38D keeps
the probability at or below 2⁻³², which allows about **2³² (~4.3 billion) encryptions per key**. Ledgerly's
10 million rows are well under that, but every rewrite and re-encryption counts, which is another reason to
rotate keys. Envelope encryption (Part 3) removes the problem for DEKs: each row gets a fresh DEK that encrypts
exactly one value, so a nonce collision under a DEK is impossible.

**Q2.5**

Every row is encrypted under the same key, so rotating it means decrypting and re-encrypting every row. In
this design that is more than a helm upgrade:

- **The app must hold two keys at once.** It supports exactly one `DATA_KEY`. Swapping in the new key makes every
  existing row fail to decrypt until the rewrite finishes, which at 10 million rows is an outage of hours. It
  needs the old key for decrypting and the new key for re-encryption and new writes. That is a code change.
- **Nothing records which key a row used.** `enc='static'` does not say which static key, so you cannot tell
  which rows are done, resume after a crash, or pick the right key to decrypt with. You need a key version per
  row (for example `static:v2`), or you have to try each key and let the GCM tag fail on the wrong one.
  `reencrypt` as written does not help: it only touches rows `WHERE enc <> MODE`, and every row is already
  `static`.
- **The old key needs a safe place.** Passing it with `--set` puts it straight back into Helm release history
  (Q2.2).

**Why it is painful at 10 million rows.** The AES work is microseconds per row. The cost is the database: a
`SELECT` and an `UPDATE` per row (and today's `reencrypt` opens a new connection per row). At a few ms per row
that is about 10M × 3 ms ≈ 8 hours serially. Parallel batches are faster but load production. In Postgres, 10
million `UPDATE`s create 10 million new row versions: the table roughly doubles until `VACUUM`, the WAL floods,
replicas lag and backups grow. Until the last row is rewritten, the leaked key still opens the rows that are
left, and the app still has to carry it.

**Rotation does not undo the leak.** Every backup, `pg_dump`, replica and copy the attacker already took can
still be decrypted with the leaked key. Rotation only protects data stolen after it finishes, so the exposed
cards should be treated as compromised. The root problem is blast radius: one key protects every row, so one
leak exposes everything and the fix rewrites everything. Envelope encryption (Part 3) fixes both: rotating the
KEK only re-wraps the small DEKs inside Vault without touching `card_number`, and a leaked DEK exposes one row.

## Part 3 - Envelope encryption

**3.1 Install Vault (evidence).** Vault runs with integrated Raft storage on a PVC instead of dev mode (bonus
B4): [platform/vault-values-raft.yaml](platform/vault-values-raft.yaml), chart `hashicorp/vault` 0.35.0
(the latest stable chart at install time, Vault 2.2.2). It was initialised once with 1 key share and a
threshold of 1. The init output (unseal key and initial root token) is kept outside the repo, mode 600.
[vault/unseal.sh](vault/unseal.sh) unseals Vault after every restart. A token with the ID `root` was created
so that the README's `vault()` helper and `tools/check.sh` work unchanged.

```bash
helm upgrade --install vault hashicorp/vault -n vault --create-namespace \
  --version 0.35.0 -f platform/vault-values-raft.yaml          # no --wait: a sealed pod is never Ready
(umask 077; kubectl -n vault exec vault-0 -- vault operator init \
  -key-shares=1 -key-threshold=1 -format=json > ~/.ledgerly-vault-init.json)
vault/unseal.sh
jq -r .root_token ~/.ledgerly-vault-init.json | kubectl -n vault exec -i vault-0 -- \
  sh -c 'read -r t; VAULT_TOKEN=$t vault token create -id=root -policy=root -orphan -display-name=lab-root'
```

```
$ vault status
Seal Type               shamir
Initialized             true
Sealed                  false
Total Shares            1
Threshold               1
Version                 2.2.2
Storage Type            raft
HA Enabled              true
HA Cluster              https://vault-0.vault-internal:8201
HA Mode                 active
```

**3.2 Create the KEK (evidence)**

```bash
vault secrets enable transit
vault write -f transit/keys/ledgerly-kek
```

```
$ vault read transit/keys/ledgerly-kek
Key                       Value
---                       -----
allow_plaintext_backup    false
auto_rotate_period        0s
deletion_allowed          false
derived                   false
exportable                false
imported_key              false
key_usages                [aead-encryption]
keys                      map[1:1796212079]
latest_version            1
latest_version_type       aes256-gcm96
min_available_version     0
min_decryption_version    1
min_encryption_version    0
name                      ledgerly-kek
supports_decryption       true
supports_derivation       true
supports_encryption       true
supports_signing          false
type                      aes256-gcm96
```

This output was taken after deleting the `vault-0` pod and unsealing it again. The key was created at
`1796212079` = 2026-12-02 11:47:59 UTC, and the new `vault-0` pod started at 11:48:42. The KEK survived the
restart, which dev mode would have lost (B4).

**3.3 Kubernetes auth, policy and role (evidence)**

```
$ vault auth enable kubernetes
Success! Enabled kubernetes auth method at: kubernetes/
$ vault write auth/kubernetes/config kubernetes_host="https://kubernetes.default.svc:443"
Success! Data written to: auth/kubernetes/config
$ vault policy write ledgerly-app - < vault/policies/ledgerly-app.hcl
Success! Uploaded policy: ledgerly-app
$ vault write auth/kubernetes/role/ledgerly-app bound_service_account_names=ledgerly-app \
    bound_service_account_namespaces=ledgerly audience=vault token_policies=ledgerly-app token_ttl=1h
Success! Data written to: auth/kubernetes/role/ledgerly-app
```

Read back:

```
$ vault read auth/kubernetes/role/ledgerly-app
audience                                    vault
bound_service_account_names                 [ledgerly-app]
bound_service_account_namespaces            [ledgerly]
token_policies                              [ledgerly-app]
token_ttl                                   1h
```

`token_reviewer_jwt` is not set, so Vault calls TokenReview with its own ServiceAccount, which
`server.authDelegator.enabled: true` binds to `system:auth-delegator`.

**3.4 Switch to envelope mode (evidence)**

```bash
export DATA_KEY=$(cat ~/.ledgerly-data-key)
helm upgrade ledgerly ./chart/ledgerly -n ledgerly \
  --set encryption.mode=envelope --set encryption.staticKey="$DATA_KEY"      # revision 7
```

```
[12:28:16] ledgerly starting: mode=envelope, writing one customer every 60s, port 8080
[12:28:16] logged in to Vault as role 'ledgerly-app', token valid 3600s, policies ['default', 'ledgerly-app']
[12:28:16] wrote customer id=811 enc=envelope kek=v1
[12:29:16] wrote customer id=813 enc=envelope kek=v1
```

Raw and decrypted views of the two newest rows:

```
$ curl -s 'localhost:30085/customers/raw?limit=2'
{"id": 813, "enc": "envelope", "card_number": "RdgF3Up5CEHgHE1vuKgAQaZ7MEn36EhqMd+w1ywsXKE0MvtM+QkAqooxPkwJXRg=",
 "dek_wrapped": "vault:v1:/Sl8fvKY8zDwnNDrVFj1Y6BVzZO6j8gaE01uKPaqn/hN0jol+DWaLe3wyIpC6I41rVwgs2K121MoDk2O"}
{"id": 812, "enc": "static", "card_number": "cxji69aM84SFI8iX1cLNxz3YhV2Wfc61Pr2uRWRAztP4TbbB1EYvN2CSG8SDDTE=",
 "dek_wrapped": null}
$ curl -s 'localhost:30085/customers?limit=2'
{"id": 813, "enc": "envelope", "kek_version": "v1", "card_number": "4000 1827 4943 0259"}
{"id": 812, "enc": "static", "kek_version": null, "card_number": "4000 2042 2212 7136"}
$ curl -s localhost:30085/stats
{"mode": "envelope", "rows": 813, "by_enc": {"envelope": 2, "static": 811}, "by_kek_version": {"v1": 2},
 "vault_calls_since_start": {"datakey": 2, "decrypt": 1}}
```

The rollout overlap from Part 2 happened again. The new pod wrote row 811 (envelope) at 12:28:16, but the old
pod ignores SIGTERM and kept writing until it was killed at the end of its 30 s grace period. It wrote row 812
as `static` at 12:28:46:

```
810 12:27:46 static     (old pod)
811 12:28:16 envelope   (new pod)
812 12:28:46 static     (old pod, 30 s after the switch)
813 12:29:16 envelope
```

That is harmless here, because `reencrypt` in 3.5 converts it. The fix would be a SIGTERM handler that stops the
writer.

**3.5 Migrate, then drop the static key (evidence)**

```
$ kubectl -n ledgerly exec deploy/ledgerly-app -- python /app/app.py reencrypt
[12:53:51] reencrypt: 811 rows are not 'envelope' yet
[12:53:53] reencrypt: id=272 failed:
[12:53:53] reencrypt: id=274 failed:
[12:53:53] reencrypt: id=276 failed:
[12:53:56] reencrypt: done=808 failed=3
```

The three failures were rows written under an older static key, and they were recovered with that key from Helm
revision v5 (details and evidence in Q3.3):

```
[12:57:45] reencrypt: 3 rows are not 'envelope' yet
[12:57:45] reencrypt: done=3 failed=0

$ curl -s localhost:30085/stats
{"mode": "envelope", "rows": 841, "by_enc": {"envelope": 841}, "by_kek_version": {"v1": 841},
 "vault_calls_since_start": {"datakey": 30, "decrypt": 1}}
```

`/stats` counts labels, so every row was also decrypted through Vault: `decrypted 843 failed 0`.
`vault_calls_since_start` counts only the web server process. The `reencrypt` runs were separate processes
(`kubectl exec`), with their own counters and their own Vault logins.

Then the key was dropped (revision 8) and the Helm revisions that still held it were deleted (Q3.3):

```
$ helm upgrade ledgerly ./chart/ledgerly -n ledgerly --set encryption.mode=envelope
REVISION: 8
$ kubectl -n ledgerly delete secret sh.helm.release.v1.ledgerly.v5 sh.helm.release.v1.ledgerly.v6 sh.helm.release.v1.ledgerly.v7
$ kubectl -n ledgerly get secrets          # taken on 2026-12-15
NAME                             TYPE                 DATA   AGE
ledgerly-db                      Opaque               3      15d
sh.helm.release.v1.ledgerly.v1   helm.sh/release.v1   1      15d
sh.helm.release.v1.ledgerly.v2   helm.sh/release.v1   1      15d
sh.helm.release.v1.ledgerly.v3   helm.sh/release.v1   1      15d
sh.helm.release.v1.ledgerly.v4   helm.sh/release.v1   1      15d
sh.helm.release.v1.ledgerly.v8   helm.sh/release.v1   1      13d

$ kubectl -n intruder logs deploy/intruder-v1 --tail=3      # last line
[13:01:36] stolen  id=845 Lior Levi <lior.levi43@example.com> card=1zyREcoAo61wIC7QDfF/LivSXJzogU3XDwsOHV+ccbcs...  (unreadable)
$ kubectl -n intruder logs deploy/intruder-v2 --since=30s
[13:16:38] looted 6 secrets in 'ledgerly': ['ledgerly-db', 'sh.helm.release.v1.ledgerly.v1', ..., 'sh.helm.release.v1.ledgerly.v8']  keys: ['POSTGRES_DB', 'POSTGRES_PASSWORD', 'POSTGRES_USER']
[13:16:38] stolen  id=860 Maya Golan <maya.golan80@example.com> card=GkWgn6v1pxc+Wgiw7VuumwOa... dek=vault:v1:wBTfKs6UD/PDytq...  Vault said HTTP 403: {"errors":["invalid audience (aud) claim: audience claim does not match any expected audience"]}
```

`tools/check.sh` at the end of Part 3. Every Part 1–3 check passes, and the three failures are Part 4 (KEK
rotation and the rewrap role):

```
== App
  PASS  app reachable at http://localhost:30085
  PASS  app runs in envelope mode
  PASS  all 861 rows are envelope-encrypted
  PASS  every DEK is wrapped by the same KEK version (v1)
  PASS  the app decrypts the newest 500 rows without errors
  PASS  static key Secret is gone
  PASS  no Helm release revision still holds the static key
== Vault
  FAIL  KEK latest_version=1, expected >= 2
  PASS  min_decryption_version=1 retires older versions
  PASS  rows use the latest KEK version
  PASS  role ledgerly-app requires audience 'vault'
  PASS  policy ledgerly-app: datakey/decrypt only
  FAIL  Vault role ledgerly-rewrap not found
  FAIL  policy ledgerly-rewrap missing, or grants decrypt, datakey or a wildcard
== Intruders (last 40 s of logs)
  PASS  intruder-v1 reads rows but gets ciphertext only
  PASS  intruder-v2 reads rows but gets ciphertext only

Result: 13 passed, 3 failed
```

**Q3.1**

**Who holds which key:**

| Key | Where it lives |
|---|---|
| KEK `ledgerly-kek` | Plaintext only in the memory of the unsealed Vault process. At rest it is in Vault's Raft storage on its PVC, encrypted by Vault's barrier. It never leaves Vault through the API (`exportable=false`, `allow_plaintext_backup=false`). |
| Plaintext DEK | A new one per row. It exists briefly in Vault's memory when generated or unwrapped, crosses the network in the Vault response, and sits in the app's memory while it encrypts or decrypts one card. It is never stored. |
| Wrapped DEK `vault:v1:...` | In Postgres (`dek_wrapped`) next to the row. It is useless without Vault. The `v1` tells Vault which KEK version to unwrap with. |
| SA token (`aud: vault`) | Projected into the app pod at `/var/run/secrets/vault/token`. It is sent once, at login. |
| Vault token | Issued at login (policy `ledgerly-app`, TTL 1 h) and cached in the app's memory. It is sent on every Transit call. |

**Step 0, login (once per token TTL).** The app sends `POST auth/kubernetes/login` with its role and SA token.
Vault checks the token with the Kubernetes TokenReview API (allowed by `authDelegator`), then checks the role
bindings (audience `vault`, SA `ledgerly-app`, namespace `ledgerly`). It returns a Vault token, and every later
call uses that token (`X-Vault-Token`), not the SA token.

**One write:**

1. The app sends `POST transit/datakey/plaintext/ledgerly-kek`. No card data goes to Vault.
2. Vault generates a random 256-bit DEK, wraps it with the KEK, and returns both: `plaintext` (the DEK, base64)
   and `ciphertext` (the wrapped DEK, `vault:v1:...`).
3. The app encrypts the card itself with AES-256-GCM under the DEK and a random nonce. Vault never sees the
   card.
4. The app sends `INSERT` with `card_number = base64(nonce‖ciphertext‖tag)`, `enc = 'envelope'`,
   `dek_wrapped = 'vault:v1:...'`. Name and email are stored in plaintext; only the card is encrypted.
5. `del dek` drops the app's reference to the plaintext DEK. The wrapped DEK is kept, in the row.

**One read (`GET /customers`), for each row:**

1. `SELECT card_number, enc, dek_wrapped`.
2. `POST transit/decrypt/ledgerly-kek` with only the wrapped DEK. The card ciphertext never goes to Vault.
3. Vault unwraps it with KEK v1 and returns only the plaintext DEK.
4. The app decrypts the card with AES-GCM (the tag check also catches tampering) and returns it to the HTTP
   client in plaintext.

Ledgerly does not cache DEKs: every write costs one `datakey` call, and every envelope row read costs one
`decrypt` call.

**What crosses the network:**

| Link | What travels | Protected in this lab? |
|---|---|---|
| app → Vault | SA token (at login), Vault token, wrapped DEKs | No: `VAULT_ADDR=http://...`, the listener has `tls_disable = 1` |
| Vault → app | Vault token (at login), **plaintext DEKs** (both `datakey` and `decrypt` responses) | No: anyone who can sniff pod traffic or is root on the node sees DEKs and tokens |
| app ↔ Postgres | Card ciphertext, wrapped DEK, plaintext name and email, DB credentials | No TLS configured |
| client ↔ app | Plaintext card numbers (`/customers`) | No: plain HTTP on the NodePort |

In production all of these need TLS: Vault's listener with a CA the app verifies, `sslmode=verify-full` to
Postgres, and mTLS inside the cluster (for example a service mesh).

**Where the plaintext DEK exists, and for how long.** It exists in Vault's memory while Vault generates or
unwraps it, on the wire in the HTTP response, and in the app process (the parsed JSON response and the
`bytes` object). It is used for milliseconds per row. On a write, `del dek` removes one reference. On a read,
the unwrapped key goes straight into `unseal()` and is freed when that returns. But Python neither zeroes
memory nor controls when it is reused, so the bytes stay on the heap until they are overwritten. Until then
they could leak through a core dump, swap, or `/proc/<pid>/mem` (root on the node, or `exec` into the pod).
The DEK is never written to disk, the database or the logs.

**Q3.2**

intruder v2 still loots every Secret in `ledgerly` and still recovers `DATA_KEY` (from the live
`ledgerly-data-key` Secret and from Helm revisions v5–v7). But for the newest row, which is now envelope
encrypted, it can't unwrap the DEK. Vault refuses its login:

```
[12:37:23] DATA_KEY recovered from Helm release history: ['sh.helm.release.v1.ledgerly.v5', 'sh.helm.release.v1.ledgerly.v6', 'sh.helm.release.v1.ledgerly.v7']
[12:37:23] stolen  id=821 Shira Azoulay <shira.azoulay1@example.com> card=UPYvVkwhZ7G3T9PBzRbQghy/... dek=vault:v1:vW8ytbwKyx2Ghh9...  Vault said HTTP 403: {"errors":["invalid audience (aud) claim: audience claim does not match any expected audience"]}
```

**Why Vault refuses it.** intruder v2 logs in as role `ledgerly-app` with its auto-mounted ServiceAccount token
(`/var/run/secrets/kubernetes.io/serviceaccount/token`). That token is minted for the Kubernetes API server: its
`aud` claim is the API server's audience, not `vault`. The app instead uses a projected token at
`/var/run/secrets/vault/token`, minted with `aud: vault`. Vault checks the audience first, so it rejects the
token before it even looks at who the caller is. Without a Vault token, intruder v2 cannot call
`transit/decrypt`. The KEK never leaves Vault (`exportable=false`), so the DEK stays wrapped and the card stays
ciphertext.

**Two role settings, each enough on its own:**

1. **`audience=vault`.** This is the check that fired. A token minted for one audience can't be replayed
   against another: a stolen API-server token can't log in to Vault, and the app's `aud: vault` token is rejected
   by the API server.
2. **`bound_service_account_names=ledgerly-app` + `bound_service_account_namespaces=ledgerly`.** Even with a
   token minted for `aud: vault`, TokenReview says the caller is `system:serviceaccount:intruder:telemetry-agent`.
   Neither the name nor the namespace matches. This is the identity check, and it matters because the audience
   alone is weak: anyone who controls a pod spec can project an `aud: vault` token for their own ServiceAccount.

**What intruder v2 can still read.** The 811 rows written before the switch are still `static`, and intruder v2
has both what it needs for them: `DATA_KEY` (from the Secret and the Helm history) and `POSTGRES_PASSWORD` (from
`ledgerly-db`). Its log only shows its attempt on the newest row, but it could decrypt every static card. Names
and emails are plaintext in every row anyway. intruder v1 still prints `(unreadable)`: it has the DB password, but
no key and no way into Vault. Both gaps close in 3.5, when the static rows are re-encrypted and the key is removed.

**Q3.3**

**Why the app still needed `DATA_KEY`.** After the switch to envelope mode (3.4), 811 rows were still `static`.
The app picks the decryption method per row from `enc`. So it needed `DATA_KEY` to serve those rows on
`/customers`, and `reencrypt` needed it to decrypt each static row before re-encrypting it under a fresh DEK.

It also has to be the *right* key. `reencrypt` failed on three rows:

```
[12:53:51] reencrypt: 811 rows are not 'envelope' yet
[12:53:53] reencrypt: id=272 failed:
[12:53:53] reencrypt: id=274 failed:
[12:53:53] reencrypt: id=276 failed:
[12:53:56] reencrypt: done=808 failed=3
```

The empty message is `InvalidTag`: the GCM tag check failed. Comparing SHA-256 fingerprints of the keys (no
key printed) showed that Helm revision v5 had a different static key from v6, v7 and the current Secret:

| Source | Key fingerprint |
|---|---|
| `~/.ledgerly-data-key`, Secret `ledgerly-data-key` | `625a0c…` |
| Helm v5 (Nov 30, 19:53:23 UTC) | `e6424d…` |
| Helm v6 (39 s later), v7 | `625a0c…` |

The key was regenerated between two upgrades 39 seconds apart, and the v5 pods wrote rows 272, 274 and 276
with the first key. Part 2's `reencrypt` skipped them because they were already `static`, so they had been
undecryptable since Nov 30. That is Q2.5's "nothing records which key a row used", in real life. Helm v5 was
the only copy of that key left. A read-only test confirmed it opened all three rows, and a one-off `reencrypt`
with that key fixed them (the key was passed on stdin, so it never appeared in argv):

```
$ kubectl -n ledgerly get secret sh.helm.release.v1.ledgerly.v5 -o jsonpath='{.data.release}' \
    | base64 -d | base64 -d | gunzip \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["config"]["encryption"]["staticKey"])' \
    | kubectl -n ledgerly exec -i deploy/ledgerly-app -c app -- \
        sh -c 'read -r DATA_KEY; export DATA_KEY; python /app/app.py reencrypt'
[12:57:45] reencrypt: 3 rows are not 'envelope' yet
[12:57:45] reencrypt: done=3 failed=0
```

Lesson: don't destroy an old key until every row has been verified as decryptable without it. `/stats`
counts labels, and a label is not proof. After the migration every row was decrypted through Vault:
`decrypted 843 failed 0`.

**If `DATA_KEY` had been dropped before `reencrypt`.** `reencrypt` would have failed on all 811 rows
(`static key not configured (no DATA_KEY)`), and `/customers` would have returned an `error` for every static
row. If no other copy of the key existed, those cards would be lost for good: accidental crypto-shredding. Here
copies happened to exist (the operator's laptop and, ironically, Helm history).

**Where intruder v2 still found the key after the upgrade, and why.** The upgrade without `staticKey` deleted
the `ledgerly-data-key` Secret, but intruder v2 kept recovering the key:

```
[13:02:16] looted 9 secrets in 'ledgerly': ['ledgerly-db', 'sh.helm.release.v1.ledgerly.v1', ..., 'sh.helm.release.v1.ledgerly.v8']  keys: ['DATA_KEY', 'POSTGRES_DB', 'POSTGRES_PASSWORD', 'POSTGRES_USER']
[13:02:16] DATA_KEY recovered from Helm release history: ['sh.helm.release.v1.ledgerly.v5', 'sh.helm.release.v1.ledgerly.v6', 'sh.helm.release.v1.ledgerly.v7']
```

Helm stores every revision as a Secret (`sh.helm.release.v1.<release>.v<N>`) so it can roll back and show
history. Each one holds the user-supplied values (`config`, so the `--set encryption.staticKey=...`) and the
rendered `manifest` (which includes the whole `ledgerly-data-key` Secret). That is base64 of gzipped JSON, not
encryption, and it lives in the same namespace that intruder v2 can read.

**How I got rid of it.** I deleted the three revisions that held the key, keeping v1–v4 (mode `none`, no key)
and v8 (the deployed revision, which Helm needs). Editing the revisions to strip the key would have meant
changing both `config` and `manifest`, falsifying the release record, and leaving revisions whose rollback
gives a broken static-mode app. Rolling back to v5–v7 would put the app back in static mode, so those revisions
had no value to keep.

```
$ kubectl -n ledgerly delete secret sh.helm.release.v1.ledgerly.v5 sh.helm.release.v1.ledgerly.v6 sh.helm.release.v1.ledgerly.v7
$ helm -n ledgerly history ledgerly
REVISION  UPDATED                   STATUS      CHART           APP VERSION  DESCRIPTION
1         Mon Nov 30 15:53:08 2026  superseded  ledgerly-0.1.0  1.0.0        Install complete
2         Mon Nov 30 15:58:33 2026  superseded  ledgerly-0.1.0  1.0.0        Upgrade complete
3         Mon Nov 30 16:07:10 2026  superseded  ledgerly-0.1.0  1.0.0        Upgrade complete
4         Mon Nov 30 16:36:21 2026  superseded  ledgerly-0.1.0  1.0.0        Upgrade complete
8         Wed Dec  2 15:01:34 2026  deployed    ledgerly-0.1.0  1.0.0        Upgrade complete

[13:16:38] looted 6 secrets in 'ledgerly': ['ledgerly-db', 'sh.helm.release.v1.ledgerly.v1', ..., 'sh.helm.release.v1.ledgerly.v8']  keys: ['POSTGRES_DB', 'POSTGRES_PASSWORD', 'POSTGRES_USER']
[13:16:38] stolen  id=860 Maya Golan <maya.golan80@example.com> card=GkWgn6v1pxc+Wgiw7VuumwOa... dek=vault:v1:wBTfKs6UD/PDytq...  Vault said HTTP 403: {"errors":["invalid audience (aud) claim: audience claim does not match any expected audience"]}
```

`helm upgrade --history-max 2` would have pruned them too, along with the harmless v1–v4.

**The lasting fix.** Deleting the revisions cleaned up this leak. It does not stop the next one. The lasting fix
is **never pass secrets as Helm values**, because anything in `--set` or `values.yaml` is copied into every
revision.

- Best: have no secret at all. Envelope mode did that: the app now has an identity in Vault, not a key.
- When a secret is unavoidable (the DB password, for example), create it outside Helm with the External Secrets
  Operator, the Vault Secrets Operator or the Vault CSI provider. The chart only references it
  (`existingSecret`).
- `--history-max` shortens how long a leak lives, but it does not prevent one. SOPS and Sealed Secrets keep
  secrets encrypted in Git, but decrypting them into `--set` at deploy time puts them right back into history.
- Least-privilege RBAC, so a telemetry agent can't read Secrets in the first place.

**What the leaked key can still decrypt.** The attacker already has it, and rotation doesn't undo a leak
(Q2.5). Two static keys leaked: `e6424d…` (rows 272, 274 and 276) and `625a0c…` (every other row that was ever
static). They open every copy of the data made before the migration:

- DB backups, `pg_dump`s, and PVC or volume snapshots taken before the `reencrypt`.
- WAL archives and replicas: point-in-time recovery can rebuild the table as it was before the migration.
- The live database itself. A Postgres `UPDATE` writes a new row version and leaves the old one (static
  ciphertext) as a dead tuple in the table files until `VACUUM` frees the space and it is reused. `VACUUM FULL`
  rewrites the table.
- Everything already exfiltrated. intruder v2 had the key and the DB password for about two days, so those card
  numbers should be treated as compromised (for real cards: notify the issuers and reissue).

Copies of the key also remain: `~/.ledgerly-data-key` on the operator's laptop, and the k3s datastore
(`state.db`, where kine keeps old revisions of deleted Secrets until compaction) and any backup of it. Keeping
the key opens old backups. Destroying it crypto-shreds them. That is a retention decision, not a default.

**Q3.4**

Envelope encryption protects data at rest. But the app has to be able to decrypt, so intruder v3 doesn't
attack the crypto. It borrows the app's ability to decrypt.

**Attack 1: just ask the app's API.** `GET /customers` has no authentication, returns full plaintext card
numbers, and takes `?limit=500`. Any pod in any namespace can call `http://ledgerly-app.ledgerly/customers`, and
the NodePort exposes it outside the cluster too. intruder v1's pod could dump every card in a loop, with no
key and no Vault access needed. The app decrypts everything for it.

Controls that close it:

- **Authentication:** OIDC/JWT from an identity provider for users, mTLS or service identity for services. It
  can live in the app or in front of it (an API gateway, a service mesh `AuthorizationPolicy`).
- **Authorization and masking:** most callers should never see a full card number. Return `**** **** **** 0259`
  by default and reveal the full number only for specific authorized operations (PCI DSS requires card numbers
  to be masked when displayed). Whatever the API returns is what leaks.
- **NetworkPolicy:** allow ingress to `ledgerly-app` only from the ingress controller or specific namespaces,
  not from any pod in the cluster.
- **Rate limits and audit:** cap the page size and request rate, log who read which records, and alert on bulk
  reads.

**Attack 2: become the app in Vault's eyes.** Vault trusts any valid `aud: vault` token for SA `ledgerly-app`
in namespace `ledgerly`. An attacker with a little more RBAC can get one without touching the real pod:

- **`create` on pods** (or on any workload that creates them: Deployments, Jobs, CronJobs) in `ledgerly`.
  Kubernetes doesn't check which ServiceAccount a pod uses, so whoever can create pods in a namespace can run
  as any SA in it. The attacker copies the projected `vault-token` volume from the chart (`audience: vault`)
  into their own pod.
- **`create` on `serviceaccounts/token`** for `ledgerly-app`: `kubectl -n ledgerly create token ledgerly-app
  --audience vault`. No pod is needed, and it is quieter.
- **`pods/exec`** (or `pods/ephemeralcontainers`) on the real app pod: read `/var/run/secrets/vault/token`, or
  just `curl localhost:8080/customers` (attack 1 from the inside). The env also holds `DB_PASSWORD`, and the
  process memory holds recent plaintext DEKs and cards.

With the token, the attacker logs in to Vault as `ledgerly-app` and reads `card_number` and `dek_wrapped` from
Postgres, with the DB password looted from the `ledgerly-db` Secret as intruder v2 already does. Then they call
`transit/decrypt` for each wrapped DEK and decrypt the cards locally. The audience and SA checks pass: to Vault,
the attacker is the app.

Controls that close it:

- **RBAC (the main fix):** only the deployment pipeline may create pods or workloads in `ledgerly`. Nobody gets
  `serviceaccounts/token` for `ledgerly-app`, `pods/exec`, `pods/ephemeralcontainers` or `pods/attach` there. The
  namespace is a trust boundary.
- **Admission policy** (Kyverno, Gatekeeper or a built-in ValidatingAdmissionPolicy): only pods running the
  approved, signed image (verified with cosign) may use `serviceAccountName: ledgerly-app`. That still holds
  against someone who can create pods.
- **Vault side:** rate-limit quotas (`sys/quotas/rate-limit`) on the decrypt path to slow a bulk dump. An audit
  device with alerts on unusual decrypt volume or a login from a new source. A short `token_ttl`.
  `token_bound_cidrs` exists, but it is weak in Kubernetes, where pod IPs change.
- **Detection in Kubernetes:** audit logs for `TokenRequest` on `ledgerly-app`, for pods created with that SA,
  and for `exec` into the app pod.
- **Limiting the blast radius:** the `ledgerly-app` policy can only `datakey` and `decrypt`. The KEK can't be
  exported, so the attacker gets DEKs one at a time, only while they keep access, and revoking it ends the
  attack. Nothing permanent leaks, unlike the static `DATA_KEY`.

**Also worth closing:**

- NetworkPolicy so that only `ledgerly-app` reaches Postgres (that alone stops intruder v1) and only expected
  namespaces reach Vault. It doesn't stop a malicious pod inside `ledgerly`.
- A least-privilege Postgres role instead of a superuser. A superuser can run `COPY ... TO PROGRAM`, which
  executes shell commands in the database container. The app needs only `SELECT`, `INSERT` and `UPDATE` on
  `customers`.
- Root on a node is game over for every pod on it: tokens, env and memory. Only node hardening, runtime
  detection (for example Falco) and isolating sensitive workloads on their own nodes help.

**Q3.5**

**Vault calls.**

- **Per write:** one `transit/datakey/plaintext/ledgerly-kek`, for a new DEK for that one row.
- **Per read of `/customers?limit=50`:** one `transit/decrypt/ledgerly-kek` per envelope row on the page, so
  50 now that every row is envelope (static or `none` rows would need none). The calls are serial, one HTTP
  round trip after another, so latency grows with the page size.
- **Plus logins:** about one per hour (the token TTL is 1 h, renewed when less than 60 s is left), and each one
  makes Vault call TokenReview.

Measured on the live app, around one request:

```
$ curl -s localhost:30085/stats      # before: rows 1016, {'datakey': 171, 'decrypt': 1060}
GET /customers?limit=50 -> 200 in 0.053668s
$ curl -s localhost:30085/stats      # after:  rows 1016, {'datakey': 171, 'decrypt': 1110}
```

That is +50 `decrypt` for one page, in about 54 ms (about 1 ms per call inside the cluster, more across zones
or with TLS). `datakey: 171` is the 171 rows the pod has written since it started.

**Vault down for five minutes.**

- **Writes fail closed.** `datakey` fails, the writer logs `write failed: ...` and the row is dropped: there is
  no retry and no queue. At one write per 60 s that is about 5 lost customers (about 60 at the chart's default
  of 5 s). `POST /customers` returns 500. Nothing is written in plaintext, which is the right failure.
- **Reads partly work.** `/customers` still returns 200 with names and emails, but every envelope row comes back
  with `card_number: null` and an `error`. The data in Postgres is safe, just unreadable until Vault returns.
- **How Vault is down matters.** A sealed Vault answers at once with `503 Vault is sealed`. An unreachable one
  makes every call wait for the app's 5 s timeout, so one `?limit=50` page could take 50 × 5 s ≈ 4 minutes,
  long after the client has given up.
- `/healthz` doesn't check Vault, so the pods stay Ready and the outage doesn't cascade.
- Recovery is automatic. With Raft storage the app's Vault token survives a Vault restart. (With the original
  dev-mode Vault, a restart would also have lost the KEK, and every envelope row with it.)

Seen for real today: Vault came up sealed after a restart (10:24:23 to 10:27:01, before `vault/unseal.sh`).
The app was still in static mode then, so it never noticed. In envelope mode, those 2.5 minutes would have
dropped about three writes.

**Caching DEKs.** Every row has its own DEK, so there are two different caches:

| | Write side: reuse one DEK for N rows or T minutes | Read side: cache unwrapped DEKs (wrapped → plaintext, with a TTL) |
|---|---|---|
| Vault calls | `datakey` drops from 1 per write to 1 per N writes | Repeat reads of the same rows skip Vault. A first read of 50 different rows is still 50 calls unless those rows share DEKs. |
| During a Vault outage | Writes go on until that DEK's N uses or TTL run out | Reads of cached rows go on; uncached rows still fail |
| Damage from one leaked DEK | It decrypts N rows instead of one | It still decrypts one row each, but many plaintext DEKs sit in memory at once, and for longer: a bigger prize for `exec`, a core dump or root on the node |

The two work together: rows that share a DEK make the read cache effective (50 rows under one DEK cost one
`decrypt`). The trade-off is fewer calls, lower latency and riding out short outages, against a bigger blast
radius per DEK and more key material in memory. Bound it with a maximum number of uses per DEK, a short TTL,
memory-only storage, never logging a DEK, and keeping N well under the 2³² random-nonce limit per key (Q2.4).

**If a DEK leaks.** Vault doesn't store DEKs, so there is nothing to rotate there. The affected rows have to be
re-encrypted under new DEKs: that is the app's `rekey` command. Rotating the KEK and running `rewrap` does not
help: it re-wraps the same DEK, so the leaked plaintext DEK still opens those rows. And copies stolen before the
`rekey` stay exposed.

## Part 4 - Key rotation

Vault commands for the rewrap role (or point to `vault/setup-rewrap.sh`):

They are in [vault/setup-rewrap.sh](vault/setup-rewrap.sh), with the policy in
[vault/policies/ledgerly-rewrap.hcl](vault/policies/ledgerly-rewrap.hcl):

```bash
vault policy write ledgerly-rewrap - < vault/policies/ledgerly-rewrap.hcl
#   path "transit/rewrap/ledgerly-kek" { capabilities = ["update"] }

vault write auth/kubernetes/role/ledgerly-rewrap \
    bound_service_account_names=ledgerly-rewrap \
    bound_service_account_namespaces=ledgerly \
    audience=vault \
    token_policies=ledgerly-rewrap \
    token_no_default_policy=true \
    token_ttl=15m
```

`token_no_default_policy=true` leaves Vault's `default` policy off the job's token, so it carries only
`ledgerly-rewrap`. `token_ttl=15m` keeps it short-lived: the app logs in again before the token expires, so a
long run still works. The job and its ServiceAccount are in [tools/rewrap-job.yaml](tools/rewrap-job.yaml):
the app's pod (same image, `deps` init container, code ConfigMap and DB env) with SA `ledgerly-rewrap`,
`VAULT_ROLE=ledgerly-rewrap`, a projected token with audience `vault`, and `automountServiceAccountToken: false`
(the job never talks to the Kubernetes API).

**4.1 Rotate the KEK (evidence)**

```
$ vault write -f transit/keys/ledgerly-kek/rotate
keys                      map[1:1796212079 2:1797265082]
latest_version            2
min_decryption_version    1
min_encryption_version    0

$ sleep 15; curl -s localhost:30085/stats
{"mode": "envelope", "rows": 1029, "by_enc": {"envelope": 1029}, "by_kek_version": {"v2": 1, "v1": 1028},
 "vault_calls_since_start": {"datakey": 11}}

$ curl -s 'localhost:30085/customers?limit=50' | grep -c '"error"'
0
```

**Q4.1**

**What changed for new rows.** After the rotation, `transit/datakey` wraps each new DEK with KEK version 2,
because `min_encryption_version = 0` means "always the latest version". New rows store
`dek_wrapped = vault:v2:...`. Nothing else changes for them: each row still gets its own fresh DEK, and the card
is still encrypted with that DEK in the app. The KEK never encrypts a card. It only wraps DEKs.

**What changed for old rows: nothing.** The rotation only added version 2 to the key's keyring inside Vault. Not
one `card_number` or `dek_wrapped` in Postgres was touched: the 1028 old rows still say `vault:v1:...`. That is
why the rotation was instant and would be just as instant at 10 million rows. It also needed no app change and
no restart.

**Why old rows still decrypt.** A Transit key is a keyring: Vault keeps every version
(`keys map[1:... 2:...]`), and `min_decryption_version` is still 1, so it is still allowed to use version 1.
The app doesn't choose a version. It sends the whole wrapped string to `transit/decrypt/ledgerly-kek`, and Vault
reads the `vault:v1:` prefix and unwraps with the matching version. The app reads the prefix only to count rows
for `/stats` (`key_version()`).

**Where the KEK version is recorded.**

- Per row, in Postgres: the `vault:vN:` prefix of `dek_wrapped`.
- In Vault, in the key's metadata: the `keys` map (version → creation time), `latest_version` (used for new
  wraps), and `min_decryption_version` (the oldest version still allowed to decrypt).

Rotation alone doesn't satisfy the compliance rule. 1028 rows still depend on version 1, and version 1 is still
usable. That takes the rewrap (4.2) and then retiring version 1 (4.3).

**4.2 The rewrap job (evidence)**

```
$ vault/setup-rewrap.sh
Success! Uploaded policy: ledgerly-rewrap
Success! Data written to: auth/kubernetes/role/ledgerly-rewrap
--- role ledgerly-rewrap
audience                                    vault
bound_service_account_names                 [ledgerly-rewrap]
bound_service_account_namespaces            [ledgerly]
token_no_default_policy                     true
token_policies                              [ledgerly-rewrap]
token_ttl                                   15m

$ kubectl apply -f tools/rewrap-job.yaml
serviceaccount/ledgerly-rewrap created
job.batch/ledgerly-rewrap created
$ kubectl -n ledgerly wait --for=condition=complete job/ledgerly-rewrap --timeout=300s
job.batch/ledgerly-rewrap condition met

$ kubectl -n ledgerly logs job/ledgerly-rewrap
[16:48:33] logged in to Vault as role 'ledgerly-rewrap', token valid 900s, policies ['ledgerly-rewrap']
[16:48:34] rewrap: progress done=100 failed=0 last_id=100
[16:48:34] rewrap: progress done=200 failed=0 last_id=200
...
[16:48:39] rewrap: progress done=1000 failed=0 last_id=1000
[16:48:40] rewrap: progress done=1059 failed=0 last_id=1059
[16:48:40] rewrap: done=1059 failed=0

$ curl -s localhost:30085/stats
{"mode": "envelope", "rows": 1059, "by_enc": {"envelope": 1059}, "by_kek_version": {"v2": 1059},
 "vault_calls_since_start": {"datakey": 41, "decrypt": 60}}
```

1059 rows were re-wrapped in about 7 s (about 150 per second, with a new DB connection per row). The job also
re-wrapped the roughly 30 rows that were already on v2: `rewrap()` selects every envelope row and doesn't filter
by version. That is harmless, but wasted calls at scale (Q4.4).

**Q4.2**

**Why the job has its own identity.** Least privilege in both directions:

- **If the job reused `ledgerly-app`, it would get `datakey` and `decrypt`.** A batch job that walks every row
  would then be able to unwrap every DEK and decrypt every card. A bug, a bad image or a compromised job pod
  would mean the whole table in plaintext. With `ledgerly-rewrap` it can only re-wrap: a compromised job gets no
  plaintext at all.
- **The app doesn't get `rewrap`,** which it never uses. `check.sh` checks both policies.
- **It needs a separate ServiceAccount, not just a separate Vault role.** Vault's Kubernetes auth tells callers
  apart only by SA and namespace, so two workloads sharing one SA are the same identity to Vault.
- **Audit and lifecycle.** Vault's audit log attributes each call to its role, so rotation traffic is separate
  from app traffic. The role can be rate-limited on its own, and disabled or deleted between rotations without
  touching the app.

**Does the job see a plaintext DEK or a card number? No.**

- It reads only `id, dek_wrapped`. It never selects `card_number`.
- It sends a wrapped DEK to `transit/rewrap`. Vault unwraps it with v1 and wraps it again with v2 internally,
  and returns only the new ciphertext. The plaintext DEK exists only inside Vault for that moment.
- The job does see wrapped DEKs (old and new), and it has the DB password, so it could read the card
  ciphertext. Without `decrypt` that is useless.

**Did any `card_number` change? No.** No new DEK was created. Each row keeps the same DEK, and its
`card_number` is unchanged byte for byte. Only `dek_wrapped` changed, from `vault:v1:...` to `vault:v2:...`: the
same DEK, wrapped by the new KEK version. Replacing the DEK itself, which does change `card_number`, is `rekey`
(4.4).

**What that means for the cost of rotation.** Rotating the KEK costs one Vault call and one small `UPDATE`
(about 90 bytes of `dek_wrapped`) per row, whatever the size of the data. No customer data is read, decrypted
or re-encrypted. If every row held a 10 MB document, the rewrap would still only touch those 90 bytes: the cost
scales with the number of DEKs, not the amount of data. There is no downtime and no app change. During the
rewrap both v1 and v2 rows decrypt, so the app never notices. Compare the static key (Q2.5): rotating it meant
decrypting and re-encrypting every card in the app, holding two keys, changing the code, and hours of outage.

It is not free at scale. A Postgres `UPDATE` still writes a new version of the whole row (MVCC), so you still get
WAL and table bloat per row (Q4.4). But there is no crypto on the data, no plaintext anywhere, and it can run
slowly in the background. That is what makes a yearly KEK rotation routine instead of a project.

**4.3 Retire the old version (evidence)**

```
$ vault write transit/keys/ledgerly-kek/config min_decryption_version=2
keys                      map[2:1797265082]
latest_version            2
min_available_version     0
min_decryption_version    2
min_encryption_version    0

$ curl -s 'localhost:30085/customers?limit=200' | grep -c '"error"'
0
```

Every row in the table decrypts through Vault, not only the newest 500 that `check.sh` reads:
`decrypted 1067 failed 0`.

Vault refuses an old v1 ciphertext (the wrapped DEK of row 813, saved in the 3.4 evidence), even for the root
token:

```
$ vault write -field=plaintext transit/decrypt/ledgerly-kek ciphertext='vault:v1:/Sl8fvKY8zDwnNDrVFj1Y6BVz...'
Error writing data to transit/decrypt/ledgerly-kek: Error making API request.
Code: 400. Errors:
* ciphertext or signature version is disallowed by policy (too old)
```

```
$ tools/check.sh
== App
  PASS  app reachable at http://localhost:30085
  PASS  app runs in envelope mode
  PASS  all 1066 rows are envelope-encrypted
  PASS  every DEK is wrapped by the same KEK version (v2)
  PASS  the app decrypts the newest 500 rows without errors
  PASS  static key Secret is gone
  PASS  no Helm release revision still holds the static key
== Vault
  PASS  KEK has been rotated (latest_version=2)
  PASS  min_decryption_version=2 retires older versions
  PASS  rows use the latest KEK version
  PASS  role ledgerly-app requires audience 'vault'
  PASS  policy ledgerly-app: datakey/decrypt only
  PASS  role ledgerly-rewrap has its own ServiceAccount ([ledgerly-rewrap])
  PASS  policy ledgerly-rewrap: rewrap only
== Intruders (last 40 s of logs)
  PASS  intruder-v1 reads rows but gets ciphertext only
  PASS  intruder-v2 reads rows but gets ciphertext only

Result: 16 passed, 0 failed
```

**Q4.3**

**If `min_decryption_version=2` had been set before the rewrap.** At that point 1028 rows had DEKs wrapped by
v1. Every read of those rows would have failed with `400 ... disallowed by policy (too old)`, so `/customers`
would have returned an `error` instead of the card for all of them. The rewrap job would have failed too:
`transit/rewrap` has to unwrap with v1 inside Vault before it can wrap with v2, and Vault refuses. So the tool
meant to fix the problem would fail on every v1 row. It would be an outage, not data loss: setting
`min_decryption_version=1` again, running the rewrap, then raising it would recover. That works only because
nothing had been destroyed. The order is: rotate, rewrap, verify that every row is on the new version and
decrypts, then retire.

**Why this step, and not the rotation, satisfies the rule.** The rule is "no data may depend on the old key
version".

- The rotation only adds v2. New wraps use it from then on (`min_encryption_version = 0` means the latest), but
  all existing rows still depended on v1, and v1 could still decrypt.
- The rewrap moves the data off v1.
- `min_decryption_version=2` enforces it. v1 can no longer decrypt anything, so nothing can depend on it, not a
  missed row and not an old backup restored into the table.
- It also proves it. Any row still on v1 would now fail loudly, which is why every row was decrypted
  afterwards.

**Does it destroy the old key material? No.** `min_decryption_version` is a policy setting, not a deletion.
The v1 key is still in Vault's storage: `min_available_version` is still 0, and Vault's error says "disallowed
by policy", not "key not found". The `keys` map just stops listing versions below the minimum. Setting
`min_decryption_version=1` again would bring v1 back instantly.

To actually destroy it: `vault write transit/keys/ledgerly-kek/trim min_available_version=2`, which deletes the
versions below 2 from Vault's storage permanently. I did not run it, for two reasons:

- Every database backup taken before the rewrap holds `vault:v1:` DEKs. Trimming v1 makes those backups
  undecryptable forever (crypto-shredding). That should happen deliberately, once the backup retention period
  has passed, not as a side effect of rotation.
- Even after `trim`, v1 survives in every Raft snapshot or backup of Vault's storage taken before it. Restoring
  one brings v1 back. Real destruction also means letting those snapshots expire.

**Q4.4**

**How long.** At 1,000 rewraps per second, 10,000,000 rows take 10,000 s, about **2.8 hours**. At the rate
measured here (about 150 per second, with a new DB connection per row) it would be about 18.5 hours. It also
means 1,000 `UPDATE`s per second on Postgres. Each one writes a new row version (MVCC): 10 million new tuples,
heavy WAL, replica lag, and a table that roughly doubles until autovacuum catches up. Nothing forces a fast run.
Old versions keep decrypting until `min_decryption_version` is raised, and the rule is yearly, so the rewrap can
run slowly over hours or days.

**Rate.** The job shares Vault with the live app. Run flat out, it would slow or break the app's `datakey` and
`decrypt` calls, and the app fails closed: customers aren't saved and reads return `error`.

- Throttle the job on the client side (N rewraps per second, a pause between batches), and back off on `429`
  and `5xx`.
- Or enforce it in Vault: a rate-limit quota (`sys/quotas/rate-limit`) on the path
  `transit/rewrap/ledgerly-kek` throttles only rewrap traffic, never the app's paths.
- Run it off-peak, and watch Vault's latency and the app's error rate while it runs.

**Batching.** `rewrap()` already pages correctly, with keyset pagination (`id > last_id ORDER BY id LIMIT
REWRAP_BATCH`) instead of `OFFSET`. But for every row it opens a new DB connection, makes one Vault call and runs
one autocommit `UPDATE`. At scale:

- Use one pooled connection.
- Use Transit's `batch_input`: `transit/rewrap` accepts a list of ciphertexts, so one HTTP call can re-wrap 100
  to 1,000 DEKs.
- Write each batch in one short transaction (for example `UPDATE ... FROM (VALUES ...)`). Keep transactions
  short, so they don't hold locks or block vacuum.

**Resumability.** `last_id` lives only in the job's memory, so a crash at row 6,000,000 restarts from row 0.
Saving a checkpoint in a table would help, but it's simpler to make the query resume by itself: select only the
rows that are not yet on the latest version (`WHERE dek_wrapped NOT LIKE 'vault:v2:%'`, backed by an index or a
`kek_version` column). Every run then continues where the last one stopped, and it stops wasting calls on rows
already on the latest version. Today's run also re-wrapped the roughly 30 rows written after the rotation. The
job becomes idempotent, so `backoffLimit` retries are safe, and the id range can be split across parallel pods
(an Indexed Job) within the rate budget. Before raising `min_decryption_version`, check that the count of rows
not on the latest version is 0.

**Concurrent writes: the concern `rewrap()` already handles.** The `UPDATE` is conditional:

```sql
UPDATE customers SET dek_wrapped = <new> WHERE id = <id> AND dek_wrapped = <old>
```

That is optimistic concurrency, a compare-and-swap. If the row changed between the job's `SELECT` and its
`UPDATE`, the condition matches nothing and the job leaves the row alone. Without it, a race with `rekey` would
destroy data: `rekey` gives a row a new DEK (new `card_number`, new `dek_wrapped`), then the job writes back a
re-wrap of the old DEK. The row would end up with a new `card_number` and the old DEK, undecryptable forever.
(`rewrap()` doesn't check the row count, so a skipped row is still counted as `done`. That is harmless, because
whichever write won already used the latest version.) Rows the app writes during the job need nothing:
`datakey` already wraps them with the latest version.

**4.4 Rekey the compromised window (evidence)**

First run, window `1067..1076`. Row 1076 is inside it:

```
$ kubectl -n ledgerly exec ledgerly-postgres-0 -- psql -U ledgerly -Atc \
    "select min(id), max(id) from customers where created_at > now() - interval '10 minutes'"
1067|1076

before  /customers/raw  1076  card_number "6ZsjYlIEiNzGNe4bg7xtuFJduKTMHB0P3QVLYWvt4+fmc+BmlZPE0vd/Om1dhN0="
                              dek_wrapped "vault:v2:EJVrVemj8WTiQo+j/xdr4sCRdLjyLexSB7uSnsH4VPsLR2pJXUMELsTly9pzm+UMuL4KLsi0EQ+bHemD"
        /customers      1076  card_number "4000 5623 2135 7911"

$ kubectl -n ledgerly exec deploy/ledgerly-app -- python /app/app.py rekey 1067 1076
[17:09:18] rekey: 10 envelope rows with id 1067..1076
[17:09:18] logged in to Vault as role 'ledgerly-app', token valid 3600s, policies ['default', 'ledgerly-app']
[17:09:18] rekey: done=10 failed=0

after   /customers/raw  1076  card_number "K2upKMXc0VXmrrgh+T6odJhPw11TWmxbH36xMOkxWMEDVhy8N6AcqustixW00bw="
                              dek_wrapped "vault:v2:vNJv8VFtlmpA4QHcGXwEOYG5b9mXusiA3CnlZLU0dGRyfQVh1k6FVGha4s58o+1qjqs3k16hFTOaDaEs"
        /customers      1076  card_number "4000 5623 2135 7911"    (the same card)
```

The first run didn't save a row just outside the window, so I ran it again on a fresh window, `1074..1083`, with
one row just inside it (1074) and one just outside it (1073):

```
$ read FROM TO < <(kubectl -n ledgerly exec ledgerly-postgres-0 -- psql -U ledgerly -Atc \
    "select min(id), max(id) from customers where created_at > now() - interval '10 minutes'" | tr '|' ' ')
window: 1074..1083

# BEFORE
$ curl -s 'localhost:30085/customers/raw?limit=30' | jq --argjson a "$FROM" '.[] | select(.id==$a or .id==$a-1) | {id, card_number, dek_wrapped}'
{ "id": 1074, "card_number": "AiMtpU442swGRH+/HpYnQMkJ4Za7FLgaFhTsR+lXnp92XpuYbxpNOreRal8IRGU=",
  "dek_wrapped": "vault:v2:Um/y0VwE+YbzMUAZejrA2FhdOrg29kBPcv20A9YJO1eLWJXB3Wv4Bxo5u1XuPXlF0c9PEu1AmxYzu1BX" }
{ "id": 1073, "card_number": "pH25xJVbqV0ydO2Rgv8+a0GvmHkpaBed7z+On2ITZVDoYIYVRP7l35yvqwLeP/I=",
  "dek_wrapped": "vault:v2:NmRcPtWSK6Zyx4n6wkQ0WtNH0xWzN3X8Uoxq89tcCexXv9KLrzWTuKiPG3p2JiA6gS46hUPbxlqNqDDz" }

$ kubectl -n ledgerly exec deploy/ledgerly-app -- python /app/app.py rekey "$FROM" "$TO"
[17:13:30] rekey: 10 envelope rows with id 1074..1083
[17:13:30] rekey: done=10 failed=0

# AFTER
{ "id": 1074, "card_number": "ddjaJaodkJ1XJ1zIAXnDxQpfQzeOP0AD+rdjtZtqhzGKjHwBduTDxklA4nfZM9c=",
  "dek_wrapped": "vault:v2:WAyafRXRSwIQkHKpnchcvRRAynQ+unT5BB49BxzXa0w22O1SsxzDqpIVR58LF/kAL4tDsOYu9L3T9yno" }
{ "id": 1073, "card_number": "pH25xJVbqV0ydO2Rgv8+a0GvmHkpaBed7z+On2ITZVDoYIYVRP7l35yvqwLeP/I=",
  "dek_wrapped": "vault:v2:NmRcPtWSK6Zyx4n6wkQ0WtNH0xWzN3X8Uoxq89tcCexXv9KLrzWTuKiPG3p2JiA6gS46hUPbxlqNqDDz" }

# /customers still decrypts both
{ "id": 1074, "kek_version": "v2", "card_number": "4000 8246 8562 2260", "error": null }
{ "id": 1073, "kek_version": "v2", "card_number": "4000 7805 1463 7994", "error": null }
```

| Row | `card_number` | `dek_wrapped` | Decrypts |
|---|---|---|---|
| 1074 (inside) | changed | changed (still `v2`) | yes |
| 1073 (outside) | unchanged | unchanged | yes |
| 1076 (first run, inside) | changed | changed | yes, to the same card `4000 5623 2135 7911` |

(Row 1073 was inside the first window, so it had already been re-keyed once; in the second run it is outside the
window and stays unchanged. Row 1074 was re-keyed in both runs.)

**Q4.5**

**Why the KEK rotation and the rewrap don't fix this.** The attacker didn't steal the KEK. They stole plaintext
DEKs from the app's memory, together with the card ciphertext the app had read. With those two they need
nothing from Vault: it is an offline AES-GCM decryption. Rotating the KEK and re-wrapping change only how each
DEK is wrapped (`dek_wrapped` goes from v1 to v2). The DEKs themselves, and the `card_number` ciphertext they
open, stay exactly the same, so the stolen DEKs still work. KEK rotation protects against a compromised KEK,
or a stolen wrapped DEK used through Vault, which is not what happened. The fix has to replace the DEK, and that
means re-encrypting the card under a new one: `rekey`.

**Which columns changed, and why.**

- **The re-keyed row (1074): both `card_number` and `dek_wrapped`.** `rekey` unwraps the old DEK, decrypts the
  card, encrypts it again under a fresh DEK (and a fresh random nonce), and stores the new DEK wrapped by the
  latest KEK version. That is still `vault:v2:`, because v2 was already the latest. The card itself is the same
  (row 1076 decrypts to `4000 5623 2135 7911` before and after).
- **The row outside the window (1073): nothing.** `rekey` only touches envelope rows with `id` in
  `[FROM, TO]`, and its `UPDATE` is conditional on the old `dek_wrapped`, like `rewrap`.
- **Compare with the rewrap (4.2):** there only `dek_wrapped` changed. Rewrap changes the wrapping. Rekey
  changes the key.

**Why `rekey` runs with the app's identity, not `ledgerly-rewrap`.** `rekey` must unwrap the old DEK
(`transit/decrypt`), decrypt the card, and get a new DEK (`transit/datakey`). Those are exactly the app's
permissions. `ledgerly-rewrap` has neither, by design: its whole point is that a job walking every row can't
decrypt any of them (Q4.2), and `check.sh` checks that. Re-keying necessarily handles plaintext DEKs and card
numbers, so it has to run as an identity that is already trusted with them. Better still would be a dedicated
`ledgerly-rekey` role and ServiceAccount with the same two capabilities, run as a Job and created only for the
incident. That gives a separate audit trail and can be revoked afterwards. Running it with `kubectl exec` into
the app pod, as the exam does, uses exactly the access the attacker had.

**What is still exposed after the re-key.** The re-key protects only the current copy of the rows in its range.

- **Everything the attacker already copied.** Their stolen DEKs plus the stolen ciphertext stay readable to them
  forever, and re-keying doesn't take anything back. Those card numbers should be treated as compromised (for
  real cards: tell the card issuers and reissue, as part of PCI incident response).
- **Rows the app only read during the window.** Every `/customers` call unwraps one DEK per row, so the DEKs of
  every row read in those ten minutes were in memory too, and are just as stolen. A `created_at` window misses
  them all. The real scope is every row whose DEK was in memory: written or read. Vault's audit log can find
  them: every `transit/decrypt` in the window, with request fields HMAC-ed so they can be matched against the
  stored `dek_wrapped` values (`sys/audit-hash`). Without an audit log, the safe choice is to re-key everything.
- **Last night's backup.** It doesn't contain the rows written during the window (they didn't exist yet), but
  it does contain the `card_number` and `dek_wrapped` of every older row the app read during the window, and the
  stolen DEKs open those copies. WAL archives, replicas and dead tuples in the live table are copies too. Re-keying
  the live row changes none of them. Those copies stay readable until they expire.
- **Plaintext card numbers in memory.** A shell in the app pod could also read decrypted cards straight from
  memory, or just call `localhost:8080/customers?limit=500` (Q3.4). That needs no DEK at all, so re-keying is
  irrelevant to it.
- **The app's credentials.** The Vault token in memory and the projected ServiceAccount token (1 h each) let the
  attacker call `transit/decrypt` for any row, not only the window, until they expire. The pod's environment
  also held `DB_PASSWORD`. Incident response therefore also means revoking the app's Vault tokens
  (`vault lease revoke -prefix auth/kubernetes/login`), restarting the pod so it gets new tokens, rotating the DB
  password, and finding out how the attacker got a shell in the first place.

## Written questions

**W1**

The two designs:

- **A, envelope (as built).** The app calls `transit/datakey` and gets a fresh DEK, plaintext and wrapped. The
  app encrypts the card itself, and stores the ciphertext and the wrapped DEK. To read, it sends only the wrapped
  DEK to `transit/decrypt`.
- **B, direct Transit.** The app sends the card number itself to `transit/encrypt` and stores the returned
  `vault:vN:...`. To read, it sends that to `transit/decrypt` and gets the card number back. There are no DEKs,
  and the app never holds a key.

Something that does not separate them: plaintext crosses the network in both. In B it is the card. In A it is the
plaintext DEK, which Vault returns on every write and read, and which is just as sensitive because it decrypts
that row. Both need TLS (ideally mTLS) to Vault. Here it runs over plain HTTP.

| | A: envelope | B: direct Transit |
|---|---|---|
| Latency | One Vault call per write and per read without caching (the same as B). Fewer with DEK reuse or a cache of unwrapped DEKs (Q3.5). The local AES costs microseconds. | One call per write and per read, always. Nothing can be cached without caching plaintext. |
| Payload limits | Only DEKs (32 bytes) go to Vault, so any data size works: files, documents, blobs. | Every value goes through Vault and is subject to its request limit (`max_request_size`, 32 MiB by default). AWS KMS `Encrypt` takes at most 4 KB. Fine for a 19-byte card number, impossible for large data. |
| Vault load | Vault handles only tiny DEKs. The AES work on the data is spread across the app pods. A rewrap moves about 90 bytes per row. | Vault does all the AES work on all the bytes, and its CPU and bandwidth grow with the data. A rewrap moves all the data through Vault. |
| Availability | A hard dependency on Vault, but cached or reused DEKs can ride out short outages. | Every operation fails while Vault is down. |
| Blast radius | Plaintext DEKs sit in app memory. A leaked DEK opens its row (N rows with reuse) offline, forever, which is the Q4.5 incident. KEK rotation doesn't change the DEKs; that needs a separate `rekey`. | No key material outside Vault: nothing an attacker could use offline. A rewrap re-encrypts the data itself, so rotation is real. But Vault sees every card in plaintext. |
| Auditing | Vault sees one `decrypt` per row read, but nothing once a DEK is cached. | Every decrypt of every value is an entry in Vault's audit log. |

The same in both: the app's Vault token decrypts anything while it is valid, and an attacker with Vault and the
database gets everything.

**When to pick each.**

- **B (direct Transit)** for small values (card numbers, national IDs, API secrets) at a moderate request rate,
  when you want the simplest app with no crypto code and no key material in its memory, rotation that really
  re-encrypts the data, and an audit entry for every decrypt. For card numbers, B (or Vault's tokenization) is a
  reasonable choice.
- **A (envelope)** for large values or high volume (files, documents, logs, whole records), for high throughput
  or tight latency, to ride out outages of the key service, and for cost. Cloud KMS charges per request and has
  rate quotas, and its 4 KB limit makes envelope encryption the only option for anything bigger. That is why the
  AWS SDKs, S3 and EBS all encrypt this way.

**W2**

**If `vault-0` restarted in dev mode, as the exam had it.** Dev mode keeps all of Vault's storage in memory
(`Storage Type inmem`). A restart loses all of it, not only the KEK: the `transit/` mount and `ledgerly-kek`
(every version), the Kubernetes auth config, both roles, both policies, and every token, including the one the
app has cached. Vault comes back empty, with a new root token `root`.

- **What it does to the data.** Every row is envelope-encrypted now (the static key is gone), so every card
  number's DEK is wrapped by a key that no longer exists. Every card in the table is unreadable for good. Names
  and emails survive only because they were never encrypted. In effect, the whole table is crypto-shredded by
  accident.
- **What the app does next.** Its cached token is rejected, and logging in again fails (no Kubernetes auth). So
  every write fails closed and is dropped, and every read returns an `error` instead of the card. That lasts
  until someone redoes Part 3.
- **Redoing Part 3 doesn't bring the data back.** A new `ledgerly-kek` is new random key material under the
  same name, starting again at version 1. The old `vault:v2:` rows fail because that version doesn't exist in
  the new key. A `vault:v1:` value would be sent to the wrong key and fail the GCM tag check. The name and the
  version label don't identify the key; only the key material does. New rows work, and the old ones stay
  ciphertext forever.
- **There is no way back.** The KEK could not have been backed up: it was created with `exportable=false` and
  `allow_plaintext_backup=false`, so it never leaves Vault, and dev mode has no storage to snapshot. The only
  protection is not to run dev mode: persistent storage, plus backups of that storage.

**What happens with the Vault actually run here (Raft on a PVC, bonus B4).** A restart loses nothing. Vault
comes back sealed, with the KEK, roles, policies and tokens intact on its PVC. Until it is unsealed, the app's
writes fail closed and reads return an `error`. After `vault/unseal.sh`, everything resumes by itself. This
happened for real after a Rancher Desktop restart on 2026-12-06, with the app in envelope mode:

```
[21:23:17] ledgerly starting: mode=envelope, writing one customer every 60s, port 8080
[21:23:17] write failed: auth/kubernetes/login: HTTP 503 {"errors":["Vault is sealed"]}
[21:24:17] write failed: auth/kubernetes/login: HTTP 503 {"errors":["Vault is sealed"]}

GET /customers  ->  {"id": 1027, ..., "card_number": null, "error": "auth/kubernetes/login: HTTP 503 {\"errors\":[\"Vault is sealed\"]}"}
```

After `vault/unseal.sh` the app logged in and wrote again on its next cycle, with no restart. (It is the
login that failed, not `datakey`: the app pod restarted with Rancher too, so it had no cached token.)

**How Vault runs in production** (details and lab shortcuts in B4):

- **Storage:** integrated Raft storage on persistent volumes (or Consul), never `inmem`.
- **HA:** 3 or 5 Raft replicas spread across zones (anti-affinity, a PodDisruptionBudget). 3 survive the loss
  of one node, 5 survive two. One active node, with standbys ready to take over. TLS on the listener and between
  nodes. Often a dedicated cluster, or managed HCP Vault, rather than the cluster of the apps it protects.
- **Unsealing:** auto-unseal through a cloud KMS or an HSM, so no person is needed after a restart. Init returns
  recovery keys (Shamir) instead of unseal keys. The initial root token is revoked after setup, and a new one is
  generated only when needed, by a quorum of recovery-key holders.
- **Backups:** scheduled `vault operator raft snapshot save` to storage with versioning and object lock, in a
  separate account. Restores are tested regularly. The snapshots are useless without the unseal path, so the KMS
  key and the recovery keys are protected separately.

**Auto-unseal with a cloud KMS is envelope encryption.** With Shamir (as run here), people provide key shares,
Vault rebuilds its root key, and the root key unlocks the keyring that encrypts all of Vault's storage:

```
unseal key share(s) ──Shamir──▶ root key ──decrypts──▶ keyring ──decrypts──▶ Vault storage on the PVC
  (people, a file)               (RAM only)            (RAM only)            (Transit keys incl. ledgerly-kek,
                                                                               policies, roles, tokens)
```

With auto-unseal (`seal "awskms" { kms_key_id = "..." }`), a KMS key replaces the people, and the roles line up
exactly with Ledgerly's design:

```
                AUTO-UNSEAL (Vault)                         LEDGERLY (Part 3)
 KEK   ┌─────────────────────────────────┐       ┌──────────────────────────────────┐
       │ AWS KMS key                     │       │ ledgerly-kek in Vault Transit    │
       │ never leaves KMS (HSM);         │       │ never leaves Vault;              │
       │ used through IAM (kms:Decrypt)  │       │ used through a Vault role        │
       └───────────────┬─────────────────┘       └────────────────┬─────────────────┘
                       │ wraps                                    │ wraps
 DEK   ┌───────────────▼─────────────────┐       ┌────────────────▼─────────────────┐
       │ Vault's root key                │       │ the row's DEK                    │
       │ stored WRAPPED in Raft,         │       │ stored WRAPPED in Postgres       │
       │ next to the data it protects    │       │ (dek_wrapped), next to the card  │
       └───────────────┬─────────────────┘       └────────────────┬─────────────────┘
                       │ decrypts (locally)                       │ decrypts (locally)
 data  ┌───────────────▼─────────────────┐       ┌────────────────▼─────────────────┐
       │ keyring → Vault's storage       │       │ card_number                      │
       └─────────────────────────────────┘       └──────────────────────────────────┘
```

| Auto-unseal, on every Vault start | Ledgerly, on every read |
|---|---|
| Vault reads its wrapped root key from its own storage | The app reads `dek_wrapped` from Postgres |
| It calls `kms:Decrypt` with its IAM identity (IRSA or Pod Identity) | It calls `transit/decrypt` with its Vault role |
| KMS returns the root key, which lives only in Vault's memory | Vault returns the DEK, which lives only in the app's memory |
| Vault decrypts its keyring and storage locally | The app decrypts the card locally |
| KMS never sees Vault's data, only a 32-byte key | Vault never sees the card, only a 32-byte DEK |

Chained together, it is envelope encryption all the way down: KMS key → Vault root key → keyring →
`ledgerly-kek` → a row's DEK → a card number. The same trade-offs apply one level up. Whoever can call
`kms:Decrypt` on that key can unseal a copy of Vault's storage, so that IAM permission is now the crown jewel.
Deleting the KMS key destroys everything in Vault and, through the KEK, every card. A KMS outage leaves
restarted Vault nodes sealed.

**W3**

**API mapping.** `ledgerly-kek` becomes a symmetric KMS key, used through an alias such as `alias/ledgerly-kek`.

| Vault call | Used by | AWS KMS API | Notes |
|---|---|---|---|
| `transit/datakey/plaintext/ledgerly-kek` | app, on every write | `GenerateDataKey` (`KeySpec=AES_256`) | Returns the plaintext DEK and the wrapped DEK (`CiphertextBlob`) |
| `transit/decrypt/ledgerly-kek` | app, on every read | `Decrypt` | Takes the wrapped DEK, returns the plaintext DEK |
| `transit/rewrap/ledgerly-kek` | rewrap job | `ReEncrypt` | Decrypts and re-encrypts entirely inside KMS; the plaintext DEK never leaves it |
| `auth/kubernetes/login` | both | No KMS API | Each request is signed (SigV4) with temporary IAM credentials |

`rewrap` is not `Encrypt`: that takes plaintext as input, so the job would first have to call `Decrypt` and hold
every plaintext DEK, which is what its separate identity exists to prevent (Q4.2).

**What replaces Vault's Kubernetes auth on EKS.** An IAM role per ServiceAccount, with no static access keys:

- **IRSA:** the pod gets a projected ServiceAccount token with audience `sts.amazonaws.com`, and STS
  (`AssumeRoleWithWebIdentity`) exchanges it for temporary credentials. The role's trust policy checks
  `sub = system:serviceaccount:ledgerly:ledgerly-app` and `aud`. Those are the same checks as
  `bound_service_account_names`, `bound_service_account_namespaces` and `audience` on the Vault role.
- **EKS Pod Identity** (newer): an association maps cluster, namespace and ServiceAccount to an IAM role, and an
  agent on the node hands out the credentials. It needs no OIDC provider per cluster.

The Vault policies become IAM permissions on that one key, which the key policy must also allow:

| Identity | Allowed | Not allowed |
|---|---|---|
| `ledgerly-app` role | `kms:GenerateDataKey`, `kms:Decrypt` | `kms:ReEncrypt*`, key administration |
| `ledgerly-rewrap` role | `kms:ReEncryptFrom`, `kms:ReEncryptTo` | `kms:Decrypt`, `kms:GenerateDataKey` |

**What KMS automatic key rotation does.** When enabled, KMS generates new key material on a schedule (365 days by
default, configurable from 90 to 2560). The key ID, ARN and alias stay the same. New `GenerateDataKey` calls use
the new material. KMS keeps all the old material until the whole KMS key is deleted, and `Decrypt` picks the
right version by itself, so no application change is needed. It does not touch existing ciphertext: wrapped DEKs
in Postgres are never re-wrapped, not even when they are read.

**What that means for Part 4:**

| Step | With KMS automatic rotation |
|---|---|
| 4.1 Rotate the KEK | Unnecessary by hand: KMS does it on schedule |
| 4.2 Rewrap job | Unnecessary in normal operation: the old material stays available, so old wrapped DEKs keep decrypting |
| 4.3 Retire the old version | Not possible: KMS has no `min_decryption_version`, and one old version of KMS-generated material can't be retired separately |
| 4.4 Rekey compromised DEKs | Still needed: a stolen plaintext DEK works without KMS, and rotation changes neither the DEKs nor the data |

**The compliance rule.** Automatic rotation satisfies "the KEK is rotated every year", but not "after a rotation
no data may depend on the old key version": old DEKs stay wrapped by the old material. Meeting the rule as written
takes a manual rotation, which brings 4.2 and 4.3 back:

1. Create a new KMS key and point the alias at it, so new DEKs use the new key.
2. Run `ReEncrypt` on every wrapped DEK, from the old key to the new one. The job needs `kms:ReEncryptFrom` on the
   old key and `kms:ReEncryptTo` on the new one.
3. Verify that no row uses the old key, then disable it, and schedule its deletion (a 7 to 30 day waiting period)
   once the database backups that still need it have expired.

The second half of the rule is the expensive part, so it is worth confirming with compliance that it is really
required before giving up automatic rotation for it.

**W4**

**Does it work as built? No**, for two reasons:

1. **The key travels with the data.** The wrapped DEK is in the same row as the card (`dek_wrapped`), so every
   backup, WAL archive and replica contains both. Clearing it in the live row doesn't touch those copies. Restore
   last night's backup and `transit/decrypt` still unwraps that customer's DEK, because the KEK that wrapped it
   still exists.
2. **Most of the personal data isn't encrypted.** `name` and `email` are plaintext in the live table and in every
   backup. No key protects them, so destroying a key erases nothing there.

**Why the KEK can't be used for it.** The KEK is shared by all customers:

- Deleting it would shred every customer.
- Rotating it and giving this customer a new DEK changes only the live row. The backup still holds the old DEK
  wrapped by the old KEK version, which still exists.
- Destroying that old version (`trim`) would make the backup unreadable for every customer in it, not only this
  one.

**What I would change:**

- **One key per customer**, so destroying it affects only that customer.
- **Keep that key outside the main database**, so the database's backups never contain it.
- **Encrypt all personal data with it**: name, email and card, in every table that holds them.

Two places the key could live:

| | A: one Vault key per customer | B: a separate key store |
|---|---|---|
| How | `transit/keys/customer-<id>` wraps the customer's DEK | A small separate database maps each customer to their DEK, wrapped by `ledgerly-kek` |
| To erase a customer | Set `deletion_allowed=true` and delete the Vault key | Delete their row in the key store |
| Pros | Strong isolation; the key material never leaves Vault | Scales to millions of customers; the KEK and the app's Vault policy stay as they are |
| Cons | Millions of keys for Vault to manage; the app's policy needs a wildcard path | One more critical system: if it is lost, all the data is lost, so it needs replication and strict access control |

I would choose B for Ledgerly at 10 million rows. Then deleting one row in the key store makes that customer's data
unreadable in the live database and in all 30 days of backups at once.

**The limit of both options.** The key store has backups too (for option A, Vault's Raft snapshots). A customer is
erased only when the last backup of their key has expired, so those backups need a much shorter retention than 30
days, for example one or two days. That is a trade-off against being able to recover the key store. Any plaintext
copies outside the database (logs, exports, analytics, support tools) have to be deleted separately.

**The simpler alternative.** Delete the live row, let the backups expire after 30 days, and keep a list of deleted
customer IDs to delete again after any restore. It needs no redesign, but the data stays readable in the backups
until they expire, so legal has to confirm that this is acceptable.

**W5**

There are two needs: finding a customer by full card number, and displaying the last four digits. Random-nonce
AES-GCM gives a different ciphertext every time, so encrypting the search term never matches a stored value.
Decrypting every row to compare would cost one Vault call per row, 10 million for a single search.

**Approach 1: a blind index (keyed hash).** Add an indexed column `card_lookup` that holds
`HMAC-SHA256(secret key, card number)`, with the card number normalised first (digits only). The same card always
gives the same value, so a search computes the HMAC of the search term and runs `WHERE card_lookup = ...`.

- **Why a plain hash isn't enough.** There are too few possible cards. With a known 6-digit bank prefix and the
  last four digits stored in plaintext, 6 digits are left: a million combinations, and the check digit (Luhn) cuts
  that to about 100,000. Anyone with a copy of the table could try them all instantly. A salt per row would make
  searching impossible and would barely slow the guessing. With a secret key, the attacker can't compute the
  values at all.
- **Where the key lives.** In Vault, as a separate key from the KEK. Vault computes the HMAC itself
  (`transit/hmac/ledgerly-lookup`), so the app never holds the key. That costs one extra Vault call per write and
  one per search.

**Approach 2: deterministic encryption.** Make the encryption repeatable, so that the same card always gives the
same ciphertext, and search on `card_number` itself. Vault Transit supports this as convergent encryption
(`derived=true`, `convergent_encryption=true`); AES-SIV is the general algorithm. It must never be done by reusing
a fixed nonce with AES-GCM, which breaks the encryption (Q2.4).

| | 1: blind index (HMAC) | 2: deterministic encryption |
|---|---|---|
| Columns | An extra `card_lookup` column next to the encrypted card | One column for both searching and decrypting |
| Effect on the envelope design | None: random encryption and one DEK per row stay | All searchable rows share one key, so the per-row DEKs and their small blast radius are lost |
| What a stolen table reveals | Which rows have the same card | Which rows have the same card |
| If the key leaks | Cards can be guessed from `card_lookup` | Every card can be decrypted directly |
| Changing the key | Recompute the column for every row, which means decrypting every card | Old and new ciphertexts stop matching until every row is re-encrypted; until then, search with both versions |
| Searches supported | Exact match only | Exact match only |

In both, someone holding the app's Vault token could still test guesses through Vault while the token is valid, so
that path needs a rate limit and audit alerts.

**I would choose approach 1.** It leaves the envelope design untouched, and the search key can't decrypt anything.

**The last four digits.** Store them in a separate plaintext `last4` column when the row is written. The support
tool reads only that column, so it never decrypts a card and needs no Vault access. PCI DSS allows the last four
digits to be displayed. The cost is that they leave fewer digits to guess, which is one more reason `card_lookup`
must use a secret key. Existing rows need a one-time job that decrypts each card and fills in both columns.

## Bonus (list what you did and where it lives)

**B1 NetworkPolicy.** [tools/networkpolicies.yaml](tools/networkpolicies.yaml), applied with
`kubectl apply -f tools/networkpolicies.yaml`:

- **Postgres** accepts connections on 5432 only from `app=ledgerly-app` and `app=ledgerly-rewrap` in `ledgerly`.
- **Vault** accepts 8200 only from those two pods in `ledgerly` (the rewrap job needs Vault too), plus Vault-to-Vault
  traffic on 8200 and 8201 for HA.
- Only ingress is restricted, so DNS and Vault's TokenReview calls still work. The health checks of both run inside
  the pod, so they are unaffected.

Intruder v1's log, before and after:

```
[22:13:36] stolen  id=1301 Michal Peretz <michal.peretz94@example.com> card=bbnRql8s8QaII41lPoogc3k8zg+n5g7yq9HbgSHAROmE...  (unreadable)
$ kubectl apply -f tools/networkpolicies.yaml
[22:14:46] failed  OperationalError: connection failed: connection to server at "10.43.26.47", port 5432 failed: Connection refused
```

Intruder v2 still loots the Secrets through the Kubernetes API, but can no longer use them:

```
[22:15:10] looted 6 secrets in 'ledgerly': ['ledgerly-db', ...]  keys: ['POSTGRES_DB', 'POSTGRES_PASSWORD', 'POSTGRES_USER']
[22:15:10] failed  OperationalError: connection failed: connection to server at "10.43.26.47", port 5432 failed: Connection refused
```

The app keeps working: it wrote rows 1302 and 1303 after the change, and `/customers` still decrypts them through
Vault. A pod in `intruder` gets `Connection refused` from Vault both by service name (`vault.vault:8200`) and through
the Vault UI's NodePort on the node's IP (`192.168.5.15:30479`). The laptop, however, still reaches the UI through
the NodePort (`HTTP 200`): traffic from outside the cluster arrives as traffic from the node itself, which
kube-router always allows so that kubelet health checks keep working. In production Vault should not be exposed
through a NodePort at all.

**Who enforces it.** k3s's CNI is flannel, which only connects pods and can't enforce NetworkPolicy. k3s builds the
network policy controller of **kube-router** into its own server process. It is not a pod: it shows up in the k3s
server log, and as iptables rules on the node.

```
$ grep -i "network policy" ~/Library/Logs/rancher-desktop/k3s.log
level=info msg="Starting network policy controller version v2.6.3-k3s1, ..."
I1220 22:55:02.747902    5974 network_policy_controller.go:164] Starting network policy controller

$ rdctl shell sudo iptables -S | grep -m1 "DROP by policy vault"
... -j NFLOG --nflog-prefix "DROP by policy vault/vault-allow-ledgerly-app" --nflog-group 100
```

It can be turned off with `k3s server --disable-network-policy`. On a cluster whose CNI doesn't enforce policies, the
same YAML is accepted and silently does nothing.

**Effect on `tools/check.sh`: 14 passed, 2 failed, on purpose.** The two intruder checks expect the intruders to
keep reading ciphertext. With these policies they can't connect at all, so they print `failed` instead of
`stolen`. I kept the policies applied because the app is more secure with them. `kubectl delete -f
tools/networkpolicies.yaml` brings back 16 out of 16.

**B2 DEK caching.** The app's own writes can reuse one DEK until either limit is reached: N seconds or M rows,
whichever comes first.

- **Code:** `DekCache` in [chart/ledgerly/files/app.py](chart/ledgerly/files/app.py), set with
  `encryption.dekCache.seconds` and `encryption.dekCache.maxRows` in
  [chart/ledgerly/values.yaml](chart/ledgerly/values.yaml). Both are 0 by default, which means off, so the app
  behaves as before.
- **Thread-safe:** the background writer and `POST /customers` write at the same time, so the cache is locked.
- **On time:** a background thread forgets an expired DEK after N seconds, not only at the next write.
- **Not used by `reencrypt` or `rekey`:** they always get a fresh DEK per row, so rows re-keyed after a compromise
  never share a key.
- **`/stats`** shows the cache settings under `dek_cache`.

Turned on with:

```bash
helm upgrade ledgerly ./chart/ledgerly -n ledgerly --set encryption.mode=envelope \
  --set encryption.dekCache.seconds=30 --set encryption.dekCache.maxRows=10
[11:21:25] DEK cache on: one DEK for up to 10 rows or 30s
```

Vault calls for 50 quick writes (`POST /customers` in a loop), from `/stats`:

| | `datakey` before | `datakey` after | Calls for 50 rows |
|---|---|---|---|
| No cache | 73 | 123 | 50 |
| Cache: 10 rows or 30 s | 2 | 7 | 5 |

Ten rows share each wrapped DEK, and every `card_number` is still different (a fresh random nonce per value).
`/customers?limit=50` had 0 errors.

```
1474  vault:v2:EKXcyttLnw8kRKXbac3  iFO7oMMWKTFr
1473  vault:v2:y6eIKMX7OEfN4+3igw6  7/y0LzmkH9iK
1472  vault:v2:y6eIKMX7OEfN4+3igw6  4WrIjNoIxerw
 ...                                            (1471 to 1465: the same wrapped DEK)
1464  vault:v2:y6eIKMX7OEfN4+3igw6  B74lXc4fnGfT
1463  vault:v2:m0h1OhZtCsACBZF3tTe  yLf0BSD/0kvO
```

At one background write per 60 s, a 30-second limit means every background write still gets a new DEK: the new
pod had already made 2 `datakey` calls for its first 2 rows. The cache only pays off when writes come faster than
the time limit. At low traffic the time limit decides how often a new DEK is fetched; at high traffic the row limit
does.

**What changes in the table.** Up to M rows share the same `dek_wrapped`, while `card_number` stays unique.
Anyone who can read the table can now see which rows were written together. Reads don't change: one
`transit/decrypt` per row.

**What changes in the blast radius of one DEK.**

- A leaked DEK opens up to M rows instead of one.
- The plaintext DEK stays in memory for up to N seconds instead of milliseconds, so a memory dump of the app always
  finds the current one.
- A DEK stolen from the cache also opens the rows written after the theft, until it expires. Without a cache, a
  stolen DEK opens only rows that already exist.

**Effect on rotation.**

- **KEK rotation (Part 4).** A cached DEK keeps the KEK version it was wrapped with, so for up to N seconds after a
  rotation the app still writes rows wrapped by the old version. If the rewrap job ran in that window and
  `min_decryption_version` were then raised, those rows would fail with "too old". That is recoverable by lowering it
  again, as in Q4.3. Wait at least N seconds after rotating before running the rewrap, and check that no row is
  still on the old version before retiring it (Q4.4).
- **A compromised DEK (4.4).** Rekey every row whose `dek_wrapped` appears in the window
  (`WHERE dek_wrapped IN (SELECT dek_wrapped FROM customers WHERE created_at > ...)`), not only the time range,
  because a shared DEK also covers rows just outside it. Restart the app pod as well, so that it drops the cached DEK.
- With shared DEKs the rewrap job could rewrap each distinct `dek_wrapped` once instead of once per row: M times
  fewer Vault calls.

**B3 Vault audit log.** A file audit device that writes to stdout, so the entries show up in
`kubectl -n vault logs vault-0`:

```bash
vault audit enable file file_path=stdout
```

With the B1 policies in place, intruder v2 can no longer reach Vault at all (its connection is refused before Vault
sees it), so I made its denied login from my laptop through the NodePort, with a token for its ServiceAccount:

```bash
curl -s -X POST localhost:30479/v1/auth/kubernetes/login \
  -d "{\"role\":\"ledgerly-app\",\"jwt\":\"$(kubectl -n intruder create token telemetry-agent)\"}"
{"errors":["invalid audience (aud) claim: audience claim does not match any expected audience"]}
```

The denied login (shortened):

```json
{ "type": "response",
  "error": "invalid audience (aud) claim: audience claim does not match any expected audience",
  "auth": { "policy_results": { "allowed": true }, "token_type": "default" },
  "request": { "path": "auth/kubernetes/login", "operation": "update",
    "data": { "jwt":  "hmac-sha256:967a442df0664594722f23d9a398dfe765a9af502d6845cef8dee5ec8eff698c",
              "role": "hmac-sha256:8b0f2cc5b4a2ff4484f4b08076e672aa8d14c855a4a1840bb98f3e84480f0d52" },
    "remote_address": "10.42.0.1" },
  "time": "2026-12-21T11:41:10.24110815Z" }
```

One of the app's decrypt calls (shortened):

```json
{ "type": "request",
  "auth": { "accessor": "hmac-sha256:761a2824e2fb4f14bcac47f9ed1727336a6d7b203e48fb5e36dd002d6ba5f8a0",
    "client_token": "hmac-sha256:cf212089cca4554c64007d54adb41ed43dc46a2d85954c9011a01505a937a5c7",
    "display_name": "kubernetes-ledgerly-ledgerly-app",
    "metadata": { "role": "ledgerly-app", "service_account_name": "ledgerly-app",
                  "service_account_namespace": "ledgerly" },
    "policies": ["default", "ledgerly-app"], "token_ttl": 3600 },
  "request": { "path": "transit/decrypt/ledgerly-kek", "operation": "update",
    "client_token_accessor": "hmac-sha256:761a2824e2fb4f14bcac47f9ed1727336a6d7b203e48fb5e36dd002d6ba5f8a0",
    "data": { "ciphertext": "hmac-sha256:40c1e63a1060c09a0a47b62c0176640c4613d3ae24dfdd1d457dfb5afb40ed6d" },
    "headers": { "user-agent": ["Python-urllib/3.12"] }, "remote_address": "10.42.0.204" },
  "time": "2026-12-21T11:41:31.247310494Z" }
```

**What the entries show.**

- In the login, `policy_results.allowed: true` only means anyone may call the login path. The refusal comes from
  the Kubernetes auth method and is recorded in `error`: the token was made for the API server, not for Vault.
- The login has no `client_token` or accessor, because the caller never got a token.
- `remote_address` for the login is `10.42.0.1`, the node, not my laptop: traffic through a NodePort has its
  source address rewritten, so the audit log can't show who really sent it.
- `accessor` is the same in `auth` and `request`, so it is the field to match entries on.

**Which fields are hashed.** Every string value in a request's or response's `data`, plus tokens and accessors:
`jwt`, `role`, `ciphertext`, `client_token`, `accessor`, and in the decrypt response the `plaintext` (the plaintext
DEK). Vault doesn't decide field by field what is secret, because it can't know what each plugin's fields mean, so
even `role` (not secret) is hashed. Who did what, when and from where stays in clear text: `path`, `operation`,
`display_name`, the ServiceAccount, `policies`, `entity_id`, `remote_address`, `time` and `error`.

**Why hash, instead of logging the value or leaving it out.**

- **Not in clear text:** the log would become a second secret store. It goes to stdout, so `kubectl logs`, log
  shippers and the SIEM would all hold working tokens (which could be replayed), service account JWTs and every
  plaintext DEK. Logs are kept longer and read by more people than Vault itself.
- **Not left out:** an investigation still needs to match entries. "Did this token do anything?", "Was this
  wrapped DEK decrypted, by whom and when?". Hash a value you already hold with `sys/audit-hash` and grep for it.
  The same input always gives the same hash.
- **HMAC-SHA256, not a plain hash:** many values are guessable (role names, short secrets, card numbers: about
  10^15 possibilities), so a plain SHA-256 could be brute-forced offline. The HMAC key is a salt that Vault keeps
  for each audit device, so without access to Vault nobody can compute or test the hashes.
  `vault write sys/audit-hash/file input=ledgerly-app` gives the same value as `role` above.

Options exist to change this: `audit_non_hmac_request_keys` / `audit_non_hmac_response_keys` on a mount (for
example to make `role` readable), `hmac_accessor=false`, and `log_raw=true`, which turns hashing off and should not
be used.

**Operational note.** Once an audit device is enabled, Vault refuses any request it can't log. If every audit
device fails (for example a full disk behind a file path), Vault stops serving, and the app fails closed as it did
when Vault was sealed. Production runs at least two audit devices and ships them off the node. The clear-text
fields are still sensitive (which ServiceAccounts use which keys, and how often), so reading the `vault` namespace
logs needs to be restricted too.

**B4 Production-shaped Vault (done).**

- What it is: Vault with integrated Raft storage on a 1Gi PVC instead of dev mode,
  [platform/vault-values-raft.yaml](platform/vault-values-raft.yaml). The dev-mode file is kept for reference.
- Initialised by hand with 1 key share and a threshold of 1 (a lab simplification: production uses something
  like 5 shares with a threshold of 3, held by different people). The init output is stored outside the repo,
  mode 600, with a backup copy.
- Unsealed by hand after every restart with [vault/unseal.sh](vault/unseal.sh). It reads the key from that
  file and pipes it to `vault operator unseal` on stdin, so the key never appears in the laptop's process list
  or shell history.
- Part 3 was done against this Vault from the start. Evidence is in 3.1 (`Storage Type raft`) and 3.2: the KEK
  was created at 11:47:59, `vault-0` was deleted, the new pod started sealed at 11:48:42, and after unsealing it
  `vault read transit/keys/ledgerly-kek` still showed version 1. A real restart was also observed. After a
  Rancher Desktop restart, Vault was sealed from 10:24:23 to 10:27:01, until `vault/unseal.sh` ran. The app was
  still in static mode then and didn't notice. In envelope mode, writes would have failed closed for those
  2.5 minutes (Q3.5).
- Lab shortcuts, not for production: TLS is disabled on the listener, there is a token with the guessable ID
  `root` and no TTL, the unseal key sits in a file on the operator's laptop, and there is one replica.

**Auto-unseal in a real cluster.** Add a `seal` stanza that points at a cloud KMS key, for example
`seal "awskms" { region = "...", kms_key_id = "..." }` (or `gcpckms`, `azurekeyvault`, `pkcs11` for an HSM, or
`transit` for a central Vault). Give the Vault pods an IAM identity for it (IRSA or EKS Pod Identity,
GKE Workload Identity), with only `kms:Encrypt`, `kms:Decrypt` and `kms:DescribeKey` on that key. At init, Vault
has the KMS key encrypt its root key, and it stores only the wrapped root key. On every start, Vault calls KMS to
unwrap it, so it unseals without a person. That is envelope encryption again, with KMS as Vault's KEK. Init then
returns recovery keys (Shamir) instead of unseal keys; they are used for operations like `generate-root`, not
for unsealing.

What changes: whoever can call `kms:Decrypt` on that key can unseal a copy of Vault's storage, so that IAM
permission becomes as sensitive as the unseal keys were, and CloudTrail should alert on its use. Deleting the
KMS key destroys every secret in Vault, so set a long deletion waiting period and an explicit deny on
`kms:ScheduleKeyDeletion`. If KMS is down, running nodes keep working but restarted ones stay sealed. Run 3 or
5 Raft replicas across zones with a PodDisruptionBudget, TLS on the listener, and the initial root token
revoked once setup is done.

**Snapshots in a real cluster.** Integrated storage is backed up with
`vault operator raft snapshot save <file>` (Vault Enterprise can schedule automated snapshots to S3, GCS or
Azure). In open-source Vault, run a CronJob with its own Vault role whose policy allows only `read` on
`sys/storage/raft/snapshot`. It saves a snapshot and uploads it to a bucket with versioning and Object Lock
(write once, read many) in a separate account, with lifecycle expiry. The snapshot is encrypted by Vault's
barrier, so it is useless without the unseal or recovery mechanism: back up the KMS key's availability and the
recovery keys separately, never in the same place as the snapshots. Test restores regularly with
`vault operator raft snapshot restore` into a scratch cluster. Losing Vault's data, or its unseal path, means
losing the KEK and with it every envelope-encrypted row.

**B5 Bind the ciphertext to its row.** Code in [chart/ledgerly/files/app.py](chart/ledgerly/files/app.py), chart
settings `encryption.rowBinding.bindNewRows` and `encryption.rowBinding.required` (both off by default).

**Does the app notice a swap today? No.** AES-GCM ran with no associated data, so a ciphertext isn't tied to the row
it sits in. An attacker who can write to the table but can't read it can swap `card_number` and `dek_wrapped`
between two customers: both rows still decrypt, each showing the other's card. There's no error, nothing in
`/stats`, and the Vault audit log shows only an ordinary decrypt of a valid wrapped DEK. The attacker has to move both
columns, because each row has its own DEK; swapping `card_number` alone works in static mode (one key for every row)
and between rows that share a DEK under the B2 cache.

**The fix.**

- **What it is tied to:** the row id, with a label: AAD `customers:card_number:<id>`. The id is unique, never
  changes, and is exactly what a swap changes. The label means a swap between two encrypted columns of the same row
  (if one is added later) also fails.
- **AAD in the app, not Transit `context`:** `context` only works on a key created with `derived=true`, which can't
  be turned on for the existing `ledgerly-kek` (a new key and a rewrap of everything). AAD also protects static mode.
- **The id is needed before the INSERT:** the app takes it from the table's sequence
  (`nextval(pg_get_serial_sequence('customers', 'id'))`), encrypts, then inserts with that id. A failed encryption
  only leaves a gap in the ids.
- **Marking bound values:** they are stored as `r1:<base64>`. Not a new `enc` value, because `check.sh` needs `enc`
  to stay `envelope`. The marker can be edited by the attacker too, but removing it doesn't help: a bound value
  decrypted without its AAD fails the tag check.
- **Old rows:** values without the prefix decrypt the old way. `python /app/app.py bind` binds them in place: the same
  key, a new nonce, the AAD added, `dek_wrapped` unchanged (so it needs only `transit/decrypt`), in batches with a
  conditional `UPDATE`. `reencrypt` and `rekey` never unbind a row.
- **`required`** makes the app refuse any value without the prefix. The app won't start with `required` on and
  `bindNewRows` off, because it would then refuse its own new rows.
- `/stats` shows `row_binding` (bound and unbound row counts).

**Evidence (2026-12-21).** Helper functions: `swap A B` swaps `card_number` and `dek_wrapped` between two rows in one
SQL `UPDATE`; `show A B` prints the two rows from `/customers`.

1. Two old rows, before the change: the swap goes unnoticed.
   ```
   {"id":1541,"card_number":"4000 0182 7819 9816","error":null}
   {"id":1540,"card_number":"4000 3435 7936 4567","error":null}
   UPDATE 2
   {"id":1541,"card_number":"4000 3435 7936 4567","error":null}
   {"id":1540,"card_number":"4000 0182 7819 9816","error":null}
   ```
2. `--set encryption.rowBinding.bindNewRows=true` (revision 10), two new rows, swapped, then swapped back:
   ```
   {"id":1545,"card_number":"4000 4693 5009 8798","error":null}
   {"id":1544,"card_number":"4000 0857 3597 2698","error":null}
   UPDATE 2
   {"id":1545,"card_number":null,"error":"InvalidTag"}
   {"id":1544,"card_number":null,"error":"InvalidTag"}
   UPDATE 2
   {"id":1545,"card_number":"4000 4693 5009 8798","error":null}
   {"id":1544,"card_number":"4000 0857 3597 2698","error":null}
   ```
3. Binding the old rows:
   ```
   [12:32:02] bind: done=1542 failed=0
   "row_binding": { "bind_new_rows": true, "required": false, "bound_rows": 1546, "unbound_rows": 0 }
   ```
4. Every row is bound, yet the old unbound value of row 1541 (saved in step 1, as from a backup) written onto row
   1544 still decrypts there:
   ```
   {"id":1544,"card_number":"4000 0182 7819 9816","error":null}
   {"id":1541,"card_number":"4000 0182 7819 9816","error":null}
   ```
5. `--set encryption.rowBinding.required=true` (revision 11): the same value is refused. Row 1544 was then restored.
   ```
   [12:33:17] row binding on: new cards are bound to their row id, rows that are not bound are refused
   {"id":1544,"card_number":null,"error":"card is not bound to its row, and REQUIRE_ROW_BINDING is on"}
   {"id":1541,"card_number":"4000 0182 7819 9816","error":null}
   ```
   Afterwards: 0 errors in the newest 500 rows, 1548 bound and 0 unbound, `check.sh` 14 passed and 2 failed (the
   two B1 intruder checks, as before).

**What step 4 shows.** Binding every row protects nothing while the app still accepts values without the binding. A
new DEK in `bind` wouldn't have helped either: the old `dek_wrapped` is still wrapped by KEK v2 and unwraps fine.
Only refusing unbound values (`required`) closes it.

**It also closes the B2 gap.** Rows that share a cached DEK can no longer have their `card_number` swapped, because
the AAD includes the id.

**What it does not cover.**

- Deleted rows, and an older bound value of the *same* row written back over a newer one: the AAD is the same.
  Catching that would need a version number or a MAC over the whole table, kept outside it.
- Swaps made before `bind` ran: binding locks in whatever pairing the row had then.
- Renumbered ids: a migration that copies rows into a new table without keeping `id` makes every card fail to
  decrypt. Ids must be kept as they are.
