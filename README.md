# Ledgerly: Envelope Encryption Practical Exam

> **Role:** Senior DevOps / Platform Engineer
> **Format:** take-home practical, about 3 hours (bonus tasks extra)
> **Environment:** your laptop (Rancher Desktop Kubernetes)

## The scenario

You have just joined the platform team at **Ledgerly**, a small fintech that stores its customers' card numbers
in Postgres. Last week customer card numbers showed up on a paste site. Forensics found that nobody broke the
application: the attacker read the rows **straight out of the database**.

Management wants the card numbers protected so that "even someone inside the database can't read them". A
developer has already added three encryption modes to the service. Your job is to roll them out one stage at a
time, attack each stage yourself to see what it really protects, and end with proper **envelope encryption**
backed by **HashiCorp Vault**, including key rotation. Then explain your decisions, as you would to the team.

---

## Architecture

```mermaid
flowchart LR
  U([You / curl]) -->|NodePort 30085| A

  subgraph nsl ["namespace: ledgerly"]
    A[ledgerly-app<br/>Python] -->|SQL| P[(ledgerly-postgres<br/>customers table)]
  end

  subgraph nsv ["namespace: vault (Part 3+)"]
    V[vault-0<br/>Transit KEK]
  end

  subgraph nsi ["namespace: intruder"]
    I1[intruder-v1<br/>leaked DB password]
    I2[intruder-v2<br/>reads every Secret]
  end

  A -.->|datakey / decrypt| V
  I1 -->|SQL every 10s| P
  I2 -->|SQL every 10s| P
  I2 -->|list Secrets| K[Kubernetes API]
  I2 -.->|login attempt| V
```

| Workload | Namespace | Image | ServiceAccount | Notes |
|---|---|---|---|---|
| `ledgerly-app` | `ledgerly` | python | `ledgerly-app` | Writes one fake customer every 5 s and serves them on port 8080 (Service: 80, NodePort 30085) |
| `ledgerly-postgres` | `ledgerly` | postgres | default | One StatefulSet, 1 Gi PVC, credentials in Secret `ledgerly-db` |
| `vault-0` | `vault` | hashicorp/vault | `vault` | Installed by you in Part 3, dev mode |
| `intruder-v1` | `intruder` | python | none | Has the database password (it's in Git). Prints the newest customer every 10 s |
| `intruder-v2` | `intruder` | python | `telemetry-agent` | A compromised "monitoring agent" whose ClusterRole can read every Secret in the cluster |

The sensitive field is `card_number`. How the app stores it depends on `encryption.mode` in the chart:

| Mode | Part | How `card_number` is stored |
|---|---|---|
| `none` | 1 | plaintext |
| `static` | 2 | AES-256-GCM with **one static key** (`DATA_KEY`) kept in a Kubernetes Secret |
| `envelope` | 3, 4 | AES-256-GCM with a **fresh data key (DEK) per row**. Vault Transit generates each DEK and wraps it with a key encryption key (**KEK**) that never leaves Vault. Only the wrapped DEK is stored, in column `dek_wrapped` |

Every row records how it was written (column `enc`), so rows from earlier stages stay readable as long as their
key is still around. The app also has three batch commands: `reencrypt` (rewrite rows that are not in the
current mode), `rewrap` (re-wrap every DEK under the newest KEK version, same DEKs) and `rekey` (give a range of
rows brand-new DEKs).

API (`http://localhost:30085`):

| Endpoint | What you get |
|---|---|
| `GET /customers?limit=N` | Newest customers, card numbers **decrypted by the app** (or the error if it can't) |
| `GET /customers/raw?limit=N` | The same rows **exactly as stored** in Postgres |
| `GET /stats` | Row counts by `enc` and by KEK version, plus the Vault calls the pod made |
| `POST /customers` | Write one more customer now |

---

## Repository layout

```
.
├── README.md                    <- this file (the exam)
├── ANSWERS.md                   <- you fill this in
├── chart/ledgerly/              <- Helm chart: app + Postgres
│   ├── values.yaml
│   ├── files/app.py             <- the service (do not modify, except in bonus tasks)
│   └── templates/
├── platform/vault-values.yaml   <- Helm values for Vault (dev mode)
├── vault/policies/              <- Vault policies (you add one in Part 4)
└── tools/
    ├── intruder-v1.yaml         <- attacker with a leaked DB password
    ├── intruder-v2.yaml         <- attacker with cluster-wide "read Secrets"
    └── check.sh                 <- self-check for the final state
```

---

## Prerequisites

| Tool | Notes |
|---|---|
| **Rancher Desktop** | Kubernetes enabled (k3s). Give it **2 CPUs and 4 GB RAM** or more. Either container engine works. |
| `kubectl` | Ships with Rancher Desktop. Check `kubectl config current-context` is `rancher-desktop`. |
| `helm` (3.6+ or 4) | Ships with Rancher Desktop, or `brew install helm`. Everything is installed with Helm. |
| `curl`, `openssl`, `bash` | Already on macOS. `jq` is handy but optional. |
| Internet access from pods | On first start the app and intruder pods `pip install` two packages from PyPI (about a minute). |

You don't need the Vault CLI on your laptop: every Vault command runs inside the Vault pod (see Part 3).

> **Reaching the API.** The app is a NodePort Service on **30085**, so try `curl localhost:30085/customers`
> first. If that doesn't answer, run `kubectl -n ledgerly port-forward svc/ledgerly-app 8085:80`, use
> `http://localhost:8085`, and pass `BASE_URL=http://localhost:8085` to `tools/check.sh`.

---

## Rules and deliverables

- Work on your own branch: `git checkout -b exam/<your-name>`. Commit at least once per Part.
- **Do not modify `chart/ledgerly/files/app.py`** for the required Parts. Bonus tasks B2 and B5 may change it.
- Anything you add to the cluster yourself lives in the repo as YAML, HCL or a script: Vault policies in
  `vault/policies/`, Kubernetes manifests in `tools/`, and the exact Vault commands you ran in `ANSWERS.md` or
  a script under `vault/`.
- Answer every **Q** and **W** question in `ANSWERS.md`. Short and precise beats long. Paste the log lines or
  command output that prove a claim.
- The final state (end of Part 4) must pass `tools/check.sh`.
- Official docs (developer.hashicorp.com, kubernetes.io, postgresql.org) are allowed. Hints at the bottom cost
  2 points each; note in `ANSWERS.md` which ones you opened.

---

## Part 1: Baseline, no encryption (10 pts)

Deploy Ledgerly:

```bash
helm upgrade --install ledgerly ./chart/ledgerly -n ledgerly --create-namespace
kubectl -n ledgerly get pods -w        # ledgerly-postgres-0 and ledgerly-app Running, 1/1
kubectl -n ledgerly logs deploy/ledgerly-app -f      # "wrote customer id=... enc=none"
```

Look at the data the way the app sees it, and the way it's stored:

```bash
curl -s 'localhost:30085/customers?limit=3'
curl -s 'localhost:30085/customers/raw?limit=3'
kubectl -n ledgerly exec ledgerly-postgres-0 -- psql -U ledgerly -c \
  "select id, name, card_number, enc from customers order by id desc limit 5"
```

Now play the attacker. Intruder v1 runs in its own namespace with the database password from
`chart/ledgerly/values.yaml`:

```bash
kubectl apply -f tools/intruder-v1.yaml
kubectl -n intruder logs deploy/intruder-v1 -f
```

- **Q1.1** Paste two lines of intruder v1's log. It never talked to the app. What two things made the theft
  possible?
- **Q1.2** Suppose Postgres ran on a cloud disk encrypted at rest (an EBS volume with a KMS key, say). Would that
  have stopped intruder v1? Which threat does disk encryption actually address, and which doesn't it?
- **Q1.3** Name two controls other than encryption that would have stopped intruder v1. Why is it still worth
  encrypting the field on top of them?

---

## Part 2: Encryption with a static key (20 pts)

The developer's first idea: encrypt the card number in the app with AES-256-GCM, using one key stored in a
Kubernetes Secret.

### 2.1 Turn it on (5 pts)

```bash
export DATA_KEY=$(openssl rand -base64 32)
echo "$DATA_KEY" > ~/.ledgerly-data-key      # you will need it again in Part 3. Never commit it.

helm upgrade ledgerly ./chart/ledgerly -n ledgerly \
  --set encryption.mode=static --set encryption.staticKey="$DATA_KEY"

kubectl -n ledgerly logs deploy/ledgerly-app -f        # "enc=static"
kubectl -n intruder logs deploy/intruder-v1 -f
curl -s 'localhost:30085/customers/raw?limit=3'
curl -s localhost:30085/stats
```

- **Q2.1** What does intruder v1 print now? Look at `/stats` and the rows written in Part 1. What does that tell
  you about switching encryption on in a system that already holds data?

### 2.2 Clean up the old rows (3 pts)

```bash
kubectl -n ledgerly exec deploy/ledgerly-app -- python /app/app.py reencrypt
curl -s localhost:30085/stats
```

### 2.3 The second intruder (12 pts)

```bash
kubectl apply -f tools/intruder-v2.yaml
kubectl -n intruder logs deploy/intruder-v2 -f
```

- **Q2.2** How did intruder v2 get the plaintext back? List every permission or fact it relied on, and where
  each one is visible (manifest, RBAC, chart).
- **Q2.3** Is a Kubernetes Secret encrypted? Where is it stored in k3s, and who can read it? Would turning on
  Kubernetes encryption at rest (`EncryptionConfiguration`, even with a KMS provider) have stopped intruder v2?
  Why or why not?
- **Q2.4** The app uses AES-256-GCM with a random 12-byte nonce for every value. Why is a symmetric cipher the
  right choice here? Why must a nonce never repeat under the same key, and roughly how many values can you
  safely encrypt under one key with random nonces?
- **Q2.5** Assume `DATA_KEY` has leaked. What does rotating it involve in this design, and why is that painful
  at 10 million rows?

---

## Part 3: Envelope encryption with Vault (30 pts)

Now the real design. Vault's **Transit** secrets engine works like a cloud KMS: it holds a named key (the KEK)
that nobody can read, and offers operations on it. The app asks Vault for a fresh DEK per row, encrypts the card
locally, stores the **wrapped** DEK next to it and forgets the plaintext DEK. To read a row it asks Vault to
unwrap the DEK. The app proves who it is with its Kubernetes ServiceAccount token (Vault's **Kubernetes auth**
method), so there is no secret to steal from a Kubernetes Secret.

### 3.1 Install Vault with Helm (5 pts)

```bash
helm repo add hashicorp https://helm.releases.hashicorp.com
helm repo update
helm search repo hashicorp/vault --versions | head -5       # pick the latest stable release
export VAULT_CHART_VERSION=0.34.0                           # pin it (0.34.0 ships Vault 2.0.3)

helm upgrade --install vault hashicorp/vault -n vault --create-namespace \
  --version "$VAULT_CHART_VERSION" -f platform/vault-values.yaml --wait

kubectl -n vault get pods                 # vault-0 1/1 Running
```

Read `platform/vault-values.yaml` before you install. Vault runs in **dev mode**: storage is in memory, it is
already unsealed, and the root token is `root`. That's fine for a lab and wrong anywhere else (W2).

Every Vault command below runs inside the pod. Define this helper in your shell (bash or zsh):

```bash
vault() { kubectl -n vault exec -i vault-0 -- env VAULT_TOKEN=root vault "$@"; }
vault status
```

The UI is optional: `kubectl -n vault port-forward svc/vault 8200`, open http://localhost:8200, token `root`.

### 3.2 Create the KEK (3 pts)

```bash
vault secrets enable transit
vault write -f transit/keys/ledgerly-kek          # aes256-gcm96, not exportable
vault read transit/keys/ledgerly-kek
```

### 3.3 Let the app, and only the app, use it (7 pts)

```bash
# 1. Vault checks pod tokens by calling the Kubernetes TokenReview API
vault auth enable kubernetes
vault write auth/kubernetes/config kubernetes_host="https://kubernetes.default.svc:443"

# 2. What the app may do: generate data keys and unwrap them, nothing else
vault policy write ledgerly-app - < vault/policies/ledgerly-app.hcl

# 3. Who counts as "the app": ServiceAccount ledgerly-app in namespace ledgerly,
#    presenting a token minted for audience "vault"
vault write auth/kubernetes/role/ledgerly-app \
    bound_service_account_names=ledgerly-app \
    bound_service_account_namespaces=ledgerly \
    audience=vault \
    token_policies=ledgerly-app \
    token_ttl=1h
```

### 3.4 Switch the app to envelope mode (5 pts)

Keep the static key for now: the existing rows were written with it.

```bash
export DATA_KEY=$(cat ~/.ledgerly-data-key)
helm upgrade ledgerly ./chart/ledgerly -n ledgerly \
  --set encryption.mode=envelope --set encryption.staticKey="$DATA_KEY"

kubectl -n ledgerly logs deploy/ledgerly-app -f    # "logged in to Vault as role 'ledgerly-app'", "enc=envelope kek=v1"
curl -s 'localhost:30085/customers/raw?limit=2'     # dek_wrapped: vault:v1:...
curl -s 'localhost:30085/customers?limit=2'
```

### 3.5 Migrate, then drop the static key (10 pts)

```bash
kubectl -n ledgerly exec deploy/ledgerly-app -- python /app/app.py reencrypt
curl -s localhost:30085/stats                       # every row "envelope"

helm upgrade ledgerly ./chart/ledgerly -n ledgerly --set encryption.mode=envelope
kubectl -n ledgerly get secrets                     # ledgerly-data-key is gone
kubectl -n intruder logs deploy/intruder-v1 --tail=3
kubectl -n intruder logs deploy/intruder-v2 -f
```

Read intruder v2's log carefully. Is the static key really gone? Make sure it can't be recovered from anything in
the `ledgerly` namespace any more, without uninstalling the release. `tools/check.sh` checks this.

- **Q3.1** Walk through one write and one read. Which component holds which key, what crosses the network, and
  what lands in Postgres? Where does the plaintext DEK exist, and for how long?
- **Q3.2** What does intruder v2 print now? Exactly why does Vault refuse it? Name the two settings on the Vault
  role that each stop it on their own.
- **Q3.3** Why did the app still need `DATA_KEY` during the migration? What would have happened if you had
  dropped it before running `reencrypt`? After the upgrade, where did intruder v2 still find the key, and why
  was it there? How did you get rid of it, and what is the lasting fix for secrets passed in as Helm values?
  Even with the key gone from the cluster, which copies of data could it still decrypt?
- **Q3.4** Design intruder v3. Give two realistic ways an attacker with a little more access could still get
  plaintext card numbers in this design (think about the app's API, its pod, and its ServiceAccount). For each,
  name the control that closes it.
- **Q3.5** Count the Vault calls: how many per write, how many per read of `/customers?limit=50`? What happens
  to writes and reads if Vault is down for five minutes? How would caching DEKs change both the number of calls
  and the damage one leaked DEK can do?

---

## Part 4: Key rotation (25 pts)

Compliance says: *"The KEK is rotated every year, and after a rotation no data may depend on the old key
version."*

### 4.1 Rotate the KEK (4 pts)

```bash
vault write -f transit/keys/ledgerly-kek/rotate
vault read transit/keys/ledgerly-kek               # latest_version, min_decryption_version
sleep 15; curl -s localhost:30085/stats            # by_kek_version
curl -s 'localhost:30085/customers?limit=50' | grep -c '"error"'
```

- **Q4.1** What changed for new rows, and for old rows? Why do the old rows still decrypt? Where is the KEK
  version recorded?

### 4.2 Write the rewrap job (12 pts)

Every DEK must end up wrapped by the newest KEK version. The app already has the logic
(`python /app/app.py rewrap`). It calls Transit's `rewrap` endpoint, which unwraps and re-wraps **inside Vault**
and returns only the new wrapped DEK. Your job is to run it safely:

1. `vault/policies/ledgerly-rewrap.hcl`: a policy that allows **only** `rewrap` on `ledgerly-kek`.
2. A Vault role `ledgerly-rewrap`, bound to a **new** ServiceAccount `ledgerly-rewrap` in namespace
   `ledgerly`, audience `vault`. Put the commands you ran in `ANSWERS.md` or `vault/setup-rewrap.sh`.
3. `tools/rewrap-job.yaml`: the ServiceAccount plus a `Job` in `ledgerly` that runs
   `python -u /app/app.py rewrap` with the same image, dependency init container, code ConfigMap and database
   env as the app (`helm get manifest ledgerly -n ledgerly` is a good starting point), plus `VAULT_ADDR`,
   `VAULT_ROLE=ledgerly-rewrap`, `VAULT_JWT_PATH` and a projected token with audience `vault`.
4. Run it, and show the job log and `/stats` with every row on the latest KEK version.

The app's policy must **not** gain `rewrap`, and the job's policy must **not** get `decrypt` or `datakey`.

- **Q4.2** Why give the job its own identity instead of reusing `ledgerly-app`? Does the job ever see a
  plaintext DEK or card number? Did any `card_number` value in Postgres change? What does that mean for the
  cost of rotation?

### 4.3 Retire the old version (4 pts)

```bash
vault write transit/keys/ledgerly-kek/config min_decryption_version=2
curl -s 'localhost:30085/customers?limit=200' | grep -c '"error"'      # expect 0
tools/check.sh
```

- **Q4.3** What would have happened if you had set `min_decryption_version=2` *before* running the rewrap job?
  Why is this step, and not the rotation itself, what satisfies the compliance rule? Does it actually destroy
  the old key material?
- **Q4.4** Production has 10 million rows, and the live app uses the same Vault. How do you run the rewrap so it
  is safe (rate, batching, resumability, concurrent writes)? Roughly how long does it take at 1,000 rewraps per
  second? The app's `rewrap()` already handles one of these concerns; which one, and how?

### 4.4 Rotate the DEKs of a compromised window (5 pts)

Security reports that an attacker had a shell inside the `ledgerly-app` pod for about ten minutes. From there it
could copy plaintext DEKs out of the process's memory, together with the ciphertext the app read from Postgres.
Every row written during that window needs a **new DEK**, not just a new wrapping of the old one.

Pick the window (the last ten minutes will do):

```bash
kubectl -n ledgerly exec ledgerly-postgres-0 -- psql -U ledgerly -Atc \
  "select min(id), max(id) from customers where created_at > now() - interval '10 minutes'"
```

Save `card_number` and `dek_wrapped` of one row just inside the range and one just outside it
(`/customers/raw`), then re-key the range:

```bash
kubectl -n ledgerly exec deploy/ledgerly-app -- python /app/app.py rekey <FROM_ID> <TO_ID>
```

Show the two rows before and after, and that `/customers` still decrypts both.

- **Q4.5** Why don't the KEK rotation and the rewrap job from 4.1 to 4.3 fix this incident? Which columns changed
  for the re-keyed row and which for the other one, and why? `rekey` runs with the app's identity: why can't
  it run as `ledgerly-rewrap`? After the re-key, what is still exposed? Think about what the attacker already
  copied, last night's database backup, and rows the app only *read* during the window.

---

## Written questions (15 pts, 3 each)

- **W1** Envelope encryption vs. sending every card number to Vault's `transit/encrypt` (no DEKs at all).
  Compare latency, payload limits, Vault load, availability and blast radius. When would you pick each?
- **W2** Vault runs in dev mode. What happens to the data if `vault-0` restarts right now? (Think it through;
  don't do it before Part 4 is done.) How is Vault run in production: storage, HA, unsealing, backups? Note
  that auto-unseal with a cloud KMS is itself envelope encryption. Explain how.
- **W3** Map the design onto AWS. Which AWS KMS API replaces each Vault call the app and the job make? What
  replaces Vault's Kubernetes auth on EKS? What does KMS automatic key rotation do, and which part of Part 4
  does it make unnecessary?
- **W4** A customer asks to be deleted (GDPR), and database backups are kept for 30 days. Someone proposes
  "crypto-shredding": delete the customer's DEK and the encrypted data becomes useless everywhere, backups
  included. Does that work with this design as built? What would you change so that it does?
- **W5** Product wants to look up customers by card number and show the last four digits in support tools. With
  random-nonce AES-GCM you can't `WHERE card_number = ...`. Give two approaches and their trade-offs.

---

## Bonus (up to +20)

Describe each bonus in `ANSWERS.md` and say where its files live.

- **B1 NetworkPolicy (+4).** Add NetworkPolicies so only `ledgerly-app` (and your rewrap job) can reach Postgres,
  and only the app can reach Vault's API. Show intruder v1's log changing. k3s enforces NetworkPolicy without
  any extra CNI: which component does it?
- **B2 DEK caching (+5).** Change the app to reuse a DEK for up to N seconds or M rows (the AWS Encryption SDK
  calls this a caching CMM). Measure the Vault calls before and after with `/stats`. What changes in the table,
  and in the blast radius of one DEK?
- **B3 Vault audit log (+3).** Enable a file audit device that writes to stdout, then find intruder v2's denied
  login and one of the app's `decrypt` calls in `kubectl -n vault logs vault-0`. Which fields does Vault hash,
  and why?
- **B4 Production-shaped Vault (+5).** Replace dev mode with integrated storage (Raft) on a PVC. Initialise and
  unseal it by hand, redo Part 3 against it, and explain how you would set up auto-unseal and snapshots in a
  real cluster.
- **B5 Bind the ciphertext to its row (+3).** An attacker with write access to the table swaps `card_number` and
  `dek_wrapped` between two customers. Does the app notice? Fix it with AES-GCM associated data (AAD), or with
  Transit's `context`, and show that a swapped row now fails to decrypt.

---

## Scoring

| Part | Points |
|---|---|
| 1. Baseline | 10 |
| 2. Static key | 20 |
| 3. Envelope encryption | 30 |
| 4. Key rotation | 25 |
| Written | 15 |
| **Total** | **100** (+20 bonus) |

Reviewers look at: correctness (does `tools/check.sh` pass), least privilege (Vault policies and roles scoped to
one key, one operation and one ServiceAccount), clarity of explanations, and clean, reviewable files and
commits.

---

## Useful commands

```bash
helm ls -A
kubectl -n ledgerly logs deploy/ledgerly-app -f
kubectl -n intruder logs deploy/intruder-v1 -f
kubectl -n intruder logs deploy/intruder-v2 -f
curl -s localhost:30085/stats

# what is really in the table
kubectl -n ledgerly exec ledgerly-postgres-0 -- psql -U ledgerly -c \
  "select id, enc, left(card_number, 24) as card, left(dek_wrapped, 16) as dek from customers order by id desc limit 10"

# Vault (with the vault() helper from Part 3)
vault read transit/keys/ledgerly-kek
vault read auth/kubernetes/role/ledgerly-app
vault policy read ledgerly-app
vault list auth/kubernetes/role

tools/check.sh
```

## Troubleshooting

- **App or intruder stuck in `Init`.** The init container is installing Python packages from PyPI. Check
  `kubectl -n ledgerly logs deploy/ledgerly-app -c deps`.
- **App logs `transit/...: HTTP 403 permission denied`.** Login worked but the policy doesn't cover that path.
  Compare `vault policy read ledgerly-app` with the key name.
- **App logs an error from `auth/kubernetes/login`.** Compare the role's ServiceAccount, namespace and audience
  with the pod (`kubectl -n ledgerly get pod -l app=ledgerly-app -o yaml | grep -A4 serviceAccountToken`).
- **Vault pod restarted and every envelope row shows an error.** Dev mode lost the KEK. That is a real lesson
  (W2), not a bug. To continue, redo 3.2 and 3.3, then start over with fresh data:
  `kubectl -n ledgerly exec ledgerly-postgres-0 -- psql -U ledgerly -c "truncate customers"`.

## Cleanup

```bash
kubectl delete -f tools/intruder-v2.yaml --ignore-not-found
kubectl delete -f tools/intruder-v1.yaml --ignore-not-found
helm -n ledgerly uninstall ledgerly
kubectl -n ledgerly delete pvc --all
kubectl delete namespace ledgerly
helm -n vault uninstall vault
kubectl delete namespace vault
```

---

## Hints (2 points each, note which ones you opened)

<details><summary>H1: Part 2, what changed and what didn't</summary>

Encryption only applies to values written after the switch. Compare `/stats` before and after `reencrypt`, and
ask yourself what intruder v1 would get if it selected the oldest row instead of the newest.
</details>

<details><summary>H2: Part 3, why Vault says no to intruder v2</summary>

Look at the token each pod presents. Decode the payload (the middle part of the JWT) of the app's
`/var/run/secrets/vault/token` and of the intruder's
`/var/run/secrets/kubernetes.io/serviceaccount/token`, and compare `aud` and `sub` with
`vault read auth/kubernetes/role/ledgerly-app`.
</details>

<details><summary>H3: Part 4, the rewrap job</summary>

Start from the app's Deployment in `helm get manifest ledgerly -n ledgerly`: keep the init container, the
`code` and `deps` volumes and the `DB_*` env, change the ServiceAccount, the command and `VAULT_ROLE`, and add
`restartPolicy: Never`. The Vault role needs the same `audience` as the projected token.
</details>

<details><summary>H4: Part 4, min_decryption_version</summary>

Vault's `rewrap` has to decrypt the old wrapped DEK before it can re-wrap it, and it obeys
`min_decryption_version` like any other decrypt.
</details>
