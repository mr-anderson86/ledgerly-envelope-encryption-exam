# Answers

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

**Q3.1**

**Q3.2**

**Q3.3**

**Q3.4**

**Q3.5**

## Part 4 - Key rotation

Vault commands for the rewrap role (or point to `vault/setup-rewrap.sh`):

```bash
```

**Q4.1**

**Q4.2**

**Q4.3**

**Q4.4**

**Q4.5**

## Written questions

**W1**

**W2**

**W3**

**W4**

**W5**

## Bonus (list what you did and where it lives)
