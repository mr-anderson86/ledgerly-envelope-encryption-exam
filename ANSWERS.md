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

**Q2.2**

**Q2.3**

**Q2.4**

**Q2.5**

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
