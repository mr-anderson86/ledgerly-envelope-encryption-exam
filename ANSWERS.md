# Answers

Candidate:
Date:
Time spent:
Hints opened:

More background and the full command output are in [ANSWERS-full.md](ANSWERS-full.md).

## Part 1 - Baseline

**Q1.1**

```
[16:05:24] LEAKED  id=166 Michal Friedman <michal.friedman27@example.com> card=4000 2872 5103 5021
[16:05:34] LEAKED  id=167 Daniel Peretz <daniel.peretz47@example.com> card=4000 4418 2525 1632
```

1. **Leaked credentials:** the DB password is in Git (`chart/ledgerly/values.yaml`), and the account is a superuser.
2. **Network access:** there is no NetworkPolicy, so any pod can reach `ledgerly-postgres.ledgerly:5432`.

The cards were stored in plaintext, so reading a row was enough.

**Q1.2** No. The storage layer decrypts every block for the running database, and intruder v1 logs in over SQL, so it
sees what the app sees.

- **Addresses:** someone who gets the raw storage, such as a stolen disk or a leaked snapshot (as long as they have no
  access to the KMS key).
- **Doesn't address:** anything that reads through the live system, such as stolen credentials, SQL injection, a
  malicious DBA or a `pg_dump`.

**Q1.3**

1. **NetworkPolicy:** allow ingress to Postgres only from `app=ledgerly-app` on port 5432.
2. **Credential management:** rotate the leaked password and keep the new one out of Git, ideally as short-lived
   credentials from Vault.

Encryption is still worth it because those controls protect one path, while the data also travels: backups, dumps,
replicas, and people with legitimate DB access. With it, reading a card takes two compromises, the database and the
key. PCI DSS also requires stored card numbers to be unreadable.

## Part 2 - Static key

**Q2.1** The newest row is now ciphertext:

```
[19:53:41] stolen  id=274 Maya Katz <maya.katz12@example.com> card=wRF8d0SQ83MTnYvQQZ9bo5SMOhZtLwewaHZ6hETPmdIT...  (unreadable)
```

But the intruder reads only the newest row. `/stats` showed `"by_enc": {"none": 272, "static": 9}`: 97% of the cards
were still plaintext. So switching encryption on is a migration, not a switch:

- It covers only new writes. Old rows need a backfill, and the app has to read both formats until it is done.
- Row 273 was still written in plaintext after the switch, because the old pod ignores SIGTERM and kept writing for
  about 30 s. The backfill must run after the old pods are gone.
- Copies in backups, the WAL and dead tuples stay in plaintext.

**2.2 evidence.** `/stats` after `python /app/app.py reencrypt`: `"rows": 317, "by_enc": {"static": 317}`. (Three of
those rows were under a different static key, which only showed up in 3.5. See Q3.3.)

**Q2.2**

```
[20:44:38] DATA_KEY recovered from Helm release history: ['sh.helm.release.v1.ledgerly.v5', 'sh.helm.release.v1.ledgerly.v6']
[20:44:38] LEAKED  id=326 Eitan Cohen <eitan.cohen21@example.com> card=4000 8164 4127 4309  (decrypted with the stolen DATA_KEY)
```

It read the Secrets through the Kubernetes API, took the DB password and the key, and decrypted locally. It relied on:

| Permission or fact | Where it is visible |
|---|---|
| ClusterRole `telemetry-agent` may `list` Secrets, which returns their full contents | `tools/intruder-v2.yaml`, ClusterRole |
| A ClusterRoleBinding applies it in every namespace | `tools/intruder-v2.yaml`, ClusterRoleBinding |
| The ServiceAccount token is mounted automatically | `tools/intruder-v2.yaml`, Deployment |
| Secrets are base64, not encrypted | API response |
| The key sits next to the DB password in the same namespace | chart `templates/data-key.yaml`, `templates/postgres.yaml` |
| Helm stores the values and manifest of every revision in Secrets, so the key is there too | `sh.helm.release.v1.ledgerly.v5`, `v6` |
| No NetworkPolicy blocks the path to Postgres | nothing in the chart |

**Q2.3** No, it is only base64-encoded. k3s stores it in SQLite at `/var/lib/rancher/k3s/server/db/state.db`, where the
DB password is readable here:

```
$ rdctl shell sudo grep -c -a "ledgerly-db-pass" /var/lib/rancher/k3s/server/db/state.db
8
```

Who can read it: anyone with RBAC read access to Secrets, anyone who can create pods in the namespace or `exec` into a
pod that uses it, root on the node, and anyone with a copy of the datastore.

Encryption at rest would not have stopped intruder v2, even with a KMS provider. The API server decrypts Secrets for
every caller that RBAC allows, and intruder v2 is one. It protects only the datastore file and its backups.

**Q2.4**

- **Why symmetric:** it is much faster, has no practical size limit and adds little overhead. Asymmetric encryption helps
  when the writer must not be able to read, but here the same app does both.
- **Why a nonce must never repeat:** GCM encrypts by XOR with a keystream made from the key and nonce. Repeat both and
  `C1 XOR C2 = P1 XOR P2`, so one known card reveals the other. It also leaks the authentication key, so an attacker can
  forge ciphertext.
- **How many values:** about 2³² (4.3 billion) per key with random 96-bit nonces (NIST SP 800-38D).

**Q2.5** Every row has to be decrypted with the old key and encrypted with the new one. In this design:

- The app holds only one `DATA_KEY`, so it needs a code change to use two during the migration.
- `enc = 'static'` doesn't say which key a row used, so you can't tell which rows are done or resume after a crash.
- `reencrypt` skips these rows, because they are already `static`.

At 10 million rows, an estimated 3 ms per row is about 8 hours, with heavy WAL and table bloat. The leaked key also
still opens every copy already stolen and every old backup.

## Part 3 - Envelope encryption

**3.1 evidence.** I installed Vault with Raft storage on a PVC instead of dev mode (bonus B4), using
[platform/vault-values-raft.yaml](platform/vault-values-raft.yaml), chart 0.35.0.

```
$ vault status
Seal Type       shamir
Sealed          false
Version         2.2.2
Storage Type    raft
HA Mode         active
```

**3.2 evidence**

```
$ vault secrets enable transit
$ vault write -f transit/keys/ledgerly-kek
$ vault read transit/keys/ledgerly-kek
deletion_allowed          false
exportable                false
keys                      map[1:1796212079]
latest_version            1
min_decryption_version    1
type                      aes256-gcm96
```

**3.3 evidence**

```
$ vault auth enable kubernetes
$ vault write auth/kubernetes/config kubernetes_host="https://kubernetes.default.svc:443"
$ vault policy write ledgerly-app - < vault/policies/ledgerly-app.hcl
$ vault write auth/kubernetes/role/ledgerly-app bound_service_account_names=ledgerly-app \
    bound_service_account_namespaces=ledgerly audience=vault token_policies=ledgerly-app token_ttl=1h
Success! Data written to: auth/kubernetes/role/ledgerly-app
```

**3.4 evidence**

```
[12:28:16] logged in to Vault as role 'ledgerly-app', token valid 3600s, policies ['default', 'ledgerly-app']
[12:28:16] wrote customer id=811 enc=envelope kek=v1

/customers/raw  id=813  enc=envelope  dek_wrapped=vault:v1:/Sl8fvKY8zDwnNDrVFj1Y6BVzZO6j8ga...
/customers      id=813  enc=envelope  kek_version=v1  card_number=4000 1827 4943 0259
/stats          "rows": 813, "by_enc": {"envelope": 2, "static": 811}
```

**3.5 evidence**

```
[12:53:51] reencrypt: 811 rows are not 'envelope' yet
[12:53:56] reencrypt: done=808 failed=3        # older static key, see Q3.3
[12:57:45] reencrypt: done=3 failed=0          # re-run with that key
/stats     "rows": 841, "by_enc": {"envelope": 841}

$ helm upgrade ledgerly ./chart/ledgerly -n ledgerly --set encryption.mode=envelope      # revision 8, no key
$ kubectl -n ledgerly delete secret sh.helm.release.v1.ledgerly.v5 sh.helm.release.v1.ledgerly.v6 sh.helm.release.v1.ledgerly.v7

$ kubectl -n ledgerly get secrets          # taken on 2026-12-15
NAME                             TYPE                 DATA   AGE
ledgerly-db                      Opaque               3      15d
sh.helm.release.v1.ledgerly.v1   helm.sh/release.v1   1      15d
sh.helm.release.v1.ledgerly.v2   helm.sh/release.v1   1      15d
sh.helm.release.v1.ledgerly.v3   helm.sh/release.v1   1      15d
sh.helm.release.v1.ledgerly.v4   helm.sh/release.v1   1      15d
sh.helm.release.v1.ledgerly.v8   helm.sh/release.v1   1      13d

[13:16:38] looted 6 secrets in 'ledgerly': [...]  keys: ['POSTGRES_DB', 'POSTGRES_PASSWORD', 'POSTGRES_USER']
```

Intruder v2 no longer finds `DATA_KEY`. I also decrypted every row through Vault: 843 worked, 0 failed.

**Q3.1**

| Key | Where it lives |
|---|---|
| KEK | Only in Vault: in memory while unsealed, encrypted in its storage. Never exported. |
| Plaintext DEK | Briefly in the memory of Vault and the app. Never stored. |
| Wrapped DEK | In Postgres, next to the row |

The app logs in once with its ServiceAccount token (`aud: vault`), gets a Vault token for an hour, and uses that for
every call.

- **Write:** the app calls `transit/datakey` and gets a new DEK, plaintext and wrapped. It encrypts the card itself, and
  stores the ciphertext and the wrapped DEK. Name and email stay in plaintext.
- **Read:** the app reads the row, sends only the wrapped DEK to `transit/decrypt`, gets the plaintext DEK back, and
  decrypts the card itself. Vault never sees a card number.

**On the network:** tokens, wrapped DEKs and **plaintext DEKs** travel between the app and Vault. In this lab that is
plain HTTP; production needs TLS.

**The plaintext DEK** is needed for milliseconds per row. `del dek` drops the reference, but Python doesn't wipe the
memory, so it can linger until it is overwritten.

**Q3.2**

```
[12:37:23] stolen  id=821 Shira Azoulay <...> card=UPYvVkwhZ7G3T9PBzRbQghy/... dek=vault:v1:vW8ytbwKyx2Ghh9...  Vault said HTTP 403: {"errors":["invalid audience (aud) claim: audience claim does not match any expected audience"]}
```

It logs in with its automatically mounted token, which is meant for the Kubernetes API, not for Vault. The two settings
that each stop it:

1. `audience=vault`: the check that fired here.
2. The ServiceAccount binding (`bound_service_account_names` and `bound_service_account_namespaces`): even with the right
   audience, it is still `intruder/telemetry-agent`, not `ledgerly/ledgerly-app`.

**Q3.3**

- **Why `DATA_KEY` was still needed:** 811 rows were still static. The app needed the key to read them, and `reencrypt`
  needed it to convert them.
- **If dropped first:** those rows could not be read or converted. Without another copy of the key, the cards are lost.
- **Where v2 still found it:** in Helm revisions v5 to v7. Helm stores each revision's values and manifest in a Secret,
  for history and rollback.
- **How I removed it:** I deleted those three revision Secrets and kept v8, the deployed one. Rolling back to them would
  have returned the app to static mode, so nothing useful was lost.
- **The lasting fix:** never pass secrets as Helm values. Create the Secret outside Helm (for example with External
  Secrets) and let the chart only reference it, or need no secret at all, as in envelope mode.
- **What the key still decrypts:** every copy made before the migration: backups, WAL archives, replicas, dead tuples in
  the live table, and whatever was already stolen.

**The three failed rows.** Rows 272, 274 and 276 failed the GCM tag check. Comparing key fingerprints showed that Helm
revision v5 had a different static key (`e6424d…`) from v6, v7 and the live Secret (`625a0c…`): the key had been
replaced between two upgrades 39 seconds apart. I recovered the rows by running `reencrypt` with the v5 key before
deleting that revision. It is Q2.5 in practice: nothing recorded which key a row used.

**Q3.4** Intruder v3 doesn't break the encryption. It borrows the app's ability to decrypt.

1. **Call the API.** `GET /customers` has no authentication and returns full card numbers to any pod.
   **Controls:** authentication and authorization, masked card numbers by default, and a NetworkPolicy on the app.
2. **Become the app.** Anyone who can create pods in `ledgerly`, request a token for its ServiceAccount
   (`serviceaccounts/token`), or `exec` into the app pod can log in to Vault as `ledgerly-app` and decrypt everything.
   **Controls:** RBAC that gives those rights only to the deployment pipeline, an admission policy that lets only the
   approved image use that ServiceAccount, and Vault audit alerts on unusual decrypt volume.

**Q3.5**

- **Per write:** 1 `datakey` call. **Per read of 50 rows:** 50 `decrypt` calls, one per envelope row. Measured: one page
  moved the counter from 1060 to 1110. There is also about one login per hour.
- **Vault down for five minutes:** writes fail and are dropped, about 5 rows at one per minute, because there is no
  retry. Nothing is written in plaintext. Reads still return names and emails, with an `error` instead of the card. It
  recovers by itself.
- **Reusing one DEK for N writes:** 1 `datakey` call per N rows, but a leaked DEK then opens N rows instead of 1.
- **Caching unwrapped DEKs for reads:** repeat reads skip Vault and survive a short outage, but more plaintext DEKs sit
  in memory for longer. Both need a short lifetime and a limit.

## Part 4 - Key rotation

Vault commands for the rewrap role: [vault/setup-rewrap.sh](vault/setup-rewrap.sh), with the policy in
[vault/policies/ledgerly-rewrap.hcl](vault/policies/ledgerly-rewrap.hcl) and the job in
[tools/rewrap-job.yaml](tools/rewrap-job.yaml).

**4.1 evidence**

```
$ vault write -f transit/keys/ledgerly-kek/rotate
keys                      map[1:1796212079 2:1797265082]
latest_version            2
min_decryption_version    1
/stats     "by_kek_version": {"v2": 1, "v1": 1028}
errors in /customers?limit=50: 0
```

**Q4.1**

- **New rows:** their DEK is wrapped by KEK version 2.
- **Old rows:** nothing changed. Rotation doesn't touch Postgres.
- **Why they still decrypt:** Vault keeps version 1, and `min_decryption_version` still allows it.
- **Where the version is recorded:** in the prefix of each `dek_wrapped` (`vault:v1:`), which Vault reads to pick the
  right version, and in the key's metadata in Vault.

**4.2 evidence**

```
[16:48:33] logged in to Vault as role 'ledgerly-rewrap', token valid 900s, policies ['ledgerly-rewrap']
[16:48:40] rewrap: done=1059 failed=0
/stats     "rows": 1059, "by_kek_version": {"v2": 1059}
```

**Q4.2**

- **Why its own identity:** the job touches every row. With the app's role it could decrypt every card. With its own it
  can only rewrap, so a compromised job exposes no plaintext. It needs its own ServiceAccount, because that is how Vault
  tells callers apart.
- **Does it see plaintext?** No. Vault unwraps and re-wraps internally and returns only the new wrapped DEK. The job never
  reads `card_number`.
- **Did any `card_number` change?** No. The DEK is the same; only its wrapping changed.
- **Cost:** one Vault call and one small update per row, whatever the size of the data, with no downtime.

**4.3 evidence**

```
$ vault write transit/keys/ledgerly-kek/config min_decryption_version=2
keys                      map[2:1797265082]
min_available_version     0
min_decryption_version    2
errors in /customers?limit=200: 0

$ tools/check.sh          # same result again on 2026-12-15, with 1285 rows
Result: 16 passed, 0 failed
```

I also decrypted every row (1067 worked, 0 failed). An old v1 ciphertext is refused: `ciphertext or signature version is
disallowed by policy (too old)`.

**Q4.3**

- **If set before the rewrap:** every v1 row would stop decrypting, and the rewrap job would fail too, because Vault has
  to unwrap with v1 first. Setting it back to 1 fixes that, so it is an outage, not data loss.
- **Why this step satisfies the rule:** rotation only adds a new version. The rewrap moves the data off v1, and this
  setting makes sure nothing can use v1 any more.
- **Is v1 destroyed?** No. It is a policy setting and can be reversed. Only `trim` deletes the key material, and that
  should wait until the old database backups, which still hold v1-wrapped DEKs, have expired.

**Q4.4** 10 million rows at 1,000 per second is about **2.8 hours**. At the 150 per second measured here it would be
about 18.5 hours.

- **Rate:** throttle the job, or set a Vault rate limit on the rewrap path only, so the live app isn't starved.
- **Batching:** use Transit's `batch_input`, one DB connection, and one short transaction per batch. Today each row costs
  a new connection and a separate call.
- **Resumability:** select only rows that aren't on the latest version, so a restarted job continues where it stopped.
- **Concurrent writes: the one `rewrap()` already handles.** Its update has `AND dek_wrapped = <old value>`, so it skips
  a row that changed in the meantime. Without that, it could overwrite a new DEK with the old one and make the row
  unreadable.

**4.4 evidence.** `rekey 1074 1083` → `done=10 failed=0`:

| Row | | `card_number` | `dek_wrapped` | Decrypts after |
|---|---|---|---|---|
| 1074, inside | before | `AiMtpU442swGRH+/...` | `vault:v2:Um/y0VwE+YbzMUAZ...` | |
| | after | `ddjaJaodkJ1XJ1zI...` | `vault:v2:WAyafRXRSwIQkHKp...` | `4000 8246 8562 2260` |
| 1073, outside | before | `pH25xJVbqV0ydO2R...` | `vault:v2:NmRcPtWSK6Zyx4n6...` | |
| | after | `pH25xJVbqV0ydO2R...` | `vault:v2:NmRcPtWSK6Zyx4n6...` | `4000 7805 1463 7994` |

In an earlier run on 1067 to 1076, row 1076 decrypted to `4000 5623 2135 7911` both before and after.

**Q4.5**

- **Why rotation and rewrap don't help:** the attacker has plaintext DEKs, which work without Vault. A rewrap keeps the
  same DEK and only changes its wrapping.
- **What changed:** the re-keyed row got a new DEK, so both `card_number` and `dek_wrapped` changed. The other row was
  outside the range, so nothing changed.
- **Why not as `ledgerly-rewrap`:** `rekey` needs `decrypt` and `datakey`, which that role must never have.
- **What is still exposed:**
  - everything already copied: treat those cards as stolen
  - rows the app only **read** in the window: their DEKs were in memory too, but `created_at` misses them. Vault's audit
    log would show which, if it had been enabled.
  - last night's backup: it holds the old copies of those read rows, and the stolen DEKs open them
  - the app's Vault token and DB password: revoke and rotate both

## Written questions

**W1** In direct Transit, the app sends each card to `transit/encrypt` and never holds a key.

| | Envelope | Direct Transit |
|---|---|---|
| Latency | One call per operation, fewer with DEK reuse or caching | One call per operation, always |
| Payload limits | None: only 32-byte DEKs go to Vault | Every value goes through Vault (32 MiB per request by default; AWS KMS takes 4 KB) |
| Vault load | Small and constant per row | Grows with the data |
| Availability | Cached DEKs can ride out a short outage | Everything stops |
| Blast radius | A leaked DEK opens its row offline | No keys in the app, but Vault sees every card |

Both need TLS, because envelope sends plaintext DEKs over the network. **Direct Transit** suits small values at moderate
volume, when the app should hold no keys and every decrypt should be audited. **Envelope** suits large data, high volume
and tight latency.

**W2**

**Dev mode:** everything is in memory, so a restart loses the KEK, the roles, the policies and the tokens. Every card
becomes unreadable for good. A new key with the same name is different key material, and the old one could not have been
backed up (`exportable=false`). Writes fail until Vault is set up again.

**Here:** I used Raft on a PVC, so a restart only leaves Vault sealed. It happened on 2026-12-06: the app logged
`write failed: ... HTTP 503 Vault is sealed`, then recovered by itself after `vault/unseal.sh`.

**Production:**

- **Storage and HA:** Raft on persistent volumes, 3 or 5 replicas across zones, with TLS.
- **Unsealing:** automatic, through a cloud KMS.
- **Backups:** scheduled Raft snapshots to separate, locked storage, with tested restores.

**Auto-unseal is envelope encryption:**

```
            Auto-unseal                              Ledgerly
KEK         cloud KMS key, never leaves KMS          ledgerly-kek, never leaves Vault
              │ wraps                                  │ wraps
DEK         Vault's root key, stored wrapped         the row's DEK, stored wrapped
              │ unlocks                                │ decrypts
Data        Vault's storage                          card_number
```

At startup Vault asks KMS to unwrap its root key, then decrypts its own storage. KMS never sees the data.

**W3**

| Vault call | AWS KMS API |
|---|---|
| `transit/datakey/plaintext` | `GenerateDataKey` |
| `transit/decrypt` | `Decrypt` |
| `transit/rewrap` | `ReEncrypt` (not `Encrypt`, which would need the plaintext DEK) |
| `auth/kubernetes/login` | None: requests are signed with temporary IAM credentials |

**Instead of Kubernetes auth:** IRSA or EKS Pod Identity, which give each ServiceAccount its own IAM role. The app's role
gets `GenerateDataKey` and `Decrypt`; the job's role gets only `ReEncryptFrom` and `ReEncryptTo`.

**Automatic rotation** creates new key material every year by default, keeps all the old material, and picks the right
one when decrypting. It never re-wraps existing DEKs.

- **Unnecessary:** the manual rotation (4.1) and, in normal operation, the rewrap job (4.2).
- **Still needed:** `rekey` (4.4), because rotation doesn't help with a stolen DEK.
- **Not possible:** retiring one old version (4.3). To meet "no data may depend on the old key version", create a new KMS
  key, `ReEncrypt` every DEK, then disable and delete the old key.

**W4** It doesn't work as built:

- The wrapped DEK is in the same row as the data, so every backup has both, and the KEK that opens it still exists.
- Name and email aren't encrypted at all.
- The KEK can't be destroyed instead, because all customers share it.

**What I would change:** give each customer one key, encrypt all their personal data with it, and keep the keys in a
separate store that the database backups never include. Deleting that one key then makes the customer's data unreadable
everywhere. The key store's own backups must expire quickly, because the customer is erased only when the last copy of
the key is gone.

**W5**

1. **A keyed hash in a separate column** (`card_lookup = HMAC(secret key, card number)`), with the key in Vault. The same
   card always gives the same value, so it can be searched. A plain hash is not enough: with the bank prefix and last
   four known, only about 100,000 cards are left to try.
2. **Deterministic encryption** (Vault's convergent encryption, or AES-SIV), so the same card always gives the same
   ciphertext.

| | Keyed hash | Deterministic encryption |
|---|---|---|
| Columns | One extra | None extra |
| Envelope design | Unchanged | Lost: all rows share one key |
| If the key leaks | Cards can be guessed | Cards can be decrypted |
| Both | Exact match only, and they show which rows have the same card | |

I would choose the keyed hash, because it keeps one DEK per row. For the last four digits, store them in their own
plaintext column, so support tools never decrypt a card.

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

**B4 Production-shaped Vault.** Raft storage on a PVC
([platform/vault-values-raft.yaml](platform/vault-values-raft.yaml)), initialised by hand and unsealed with
[vault/unseal.sh](vault/unseal.sh) after every restart. All of Part 3 was done against it.

- **Proof that the KEK survives a restart:** it was created at 11:47:59 (the timestamp in 3.2), the pod was deleted and
  started again at 11:48:42, and after unsealing the same key was still there.
- **Lab shortcuts:** one replica, no TLS, one key share kept in a file on my laptop, and a token with the ID `root`.
- **Auto-unseal in a real cluster:** a `seal "awskms"` block, with an IAM role for the Vault pods that may use only that
  KMS key. Whoever can use that key can unseal a copy of Vault, so its permissions and deletion need tight control.
- **Snapshots in a real cluster:** a scheduled `vault operator raft snapshot save`, uploaded to locked storage in a
  separate account, with regular restore tests.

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
