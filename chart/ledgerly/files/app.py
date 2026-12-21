#!/usr/bin/env python3
"""Ledgerly customers service.

Writes a new (fake) customer into Postgres every few seconds and serves them over HTTP.
The card number is the sensitive field. How it is protected depends on ENCRYPTION_MODE:

  none      stored as plaintext
  static    AES-256-GCM with one static key (DATA_KEY, from a Kubernetes Secret)
  envelope  AES-256-GCM with a fresh data key (DEK) per row; the DEK is generated and
            wrapped by a key encryption key (KEK) in Vault Transit, and only the wrapped
            DEK is stored next to the row

Every row records how it was written (column "enc"), so rows from earlier stages stay
readable as long as their key is still available.

DEK caching (bonus B2): with DEK_CACHE_SECONDS and DEK_CACHE_MAX_ROWS both > 0, the service's own
writes reuse one DEK until either limit is reached, so fewer transit/datakey calls. Off by default.
The batch jobs (reencrypt, rekey) always use a fresh DEK per row.

Row binding (bonus B5): with BIND_TO_ROW=true, a card is encrypted with AES-GCM associated data (AAD)
"customers:card_number:<id>", and stored as "r1:<base64>". Moving the encrypted card (and its wrapped DEK)
to another row then fails the GCM tag check. Rows without the "r1:" prefix are older and decrypt without
AAD, so they can still be swapped. "bind" binds them, and REQUIRE_ROW_BINDING=true then refuses any
row that is not bound. The prefix can't be used to downgrade a bound row: without the AAD its tag fails.

Usage:
  python app.py serve        HTTP API on :8080 plus the background writer (default)
  python app.py reencrypt    rewrite every row that is not in the current mode
  python app.py rewrap       re-wrap every envelope DEK under the latest KEK version
                             (needs only transit/rewrap in Vault, never sees a DEK)
  python app.py rekey A B    give envelope rows with id A..B a brand-new DEK: decrypt with the old
                             DEK, encrypt again with a fresh one (needs datakey and decrypt)
  python app.py bind         bind every row that is not bound yet to its id (same key, new nonce,
                             AAD added; needs decrypt only)

Dependencies: psycopg 3 and cryptography (installed by the pod's init container).
"""
import base64
import json
import os
import random
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import psycopg
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MODE = os.environ.get("ENCRYPTION_MODE", "none")
WRITE_INTERVAL = float(os.environ.get("WRITE_INTERVAL_SECONDS", "5"))
PORT = int(os.environ.get("PORT", "8080"))
DEK_CACHE_SECONDS = float(os.environ.get("DEK_CACHE_SECONDS", "0"))
DEK_CACHE_MAX_ROWS = int(os.environ.get("DEK_CACHE_MAX_ROWS", "0"))
BIND_TO_ROW = os.environ.get("BIND_TO_ROW", "false").lower() == "true"
REQUIRE_ROW_BINDING = os.environ.get("REQUIRE_ROW_BINDING", "false").lower() == "true"
BOUND_PREFIX = "r1:"  # base64 never contains ':', so this can't be confused with an unbound value

DB = dict(
    host=os.environ.get("DB_HOST", "ledgerly-postgres"),
    port=int(os.environ.get("DB_PORT", "5432")),
    dbname=os.environ.get("DB_NAME", "ledgerly"),
    user=os.environ.get("DB_USER", "ledgerly"),
    password=os.environ.get("DB_PASSWORD", ""),
    connect_timeout=5,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS customers (
    id          BIGSERIAL PRIMARY KEY,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    name        TEXT NOT NULL,
    email       TEXT NOT NULL,
    card_number TEXT NOT NULL,             -- plaintext, or base64(nonce || ciphertext || tag)
    enc         TEXT NOT NULL DEFAULT 'none',  -- none | static | envelope
    dek_wrapped TEXT                       -- envelope only: the DEK wrapped by Vault, "vault:vN:..."
);
"""

FIRST = ["Noa", "Yossi", "Maya", "Daniel", "Tamar", "Omer", "Shira", "Itai", "Lior", "Avigail",
         "Eitan", "Michal", "Ron", "Yael", "Amit", "Dana"]
LAST = ["Cohen", "Levi", "Mizrahi", "Peretz", "Biton", "Friedman", "Azoulay", "Katz", "Avraham",
        "Shapiro", "Golan", "Ben-David"]


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def db():
    return psycopg.connect(**DB, autocommit=True)


def wait_for_db():
    for attempt in range(60):
        try:
            with db() as conn:
                conn.execute(SCHEMA)
            return
        except psycopg.OperationalError as e:
            log(f"waiting for Postgres ({attempt + 1}/60): {str(e).splitlines()[0]}")
            time.sleep(2)
    sys.exit("Postgres never became reachable")


# ---------------------------------------------------------------- crypto primitives

def seal(key: bytes, plaintext: str, aad: bytes = None) -> str:
    """AES-256-GCM with a random 96-bit nonce. Output: base64(nonce || ciphertext || tag).
    aad (associated data) is not stored, but the tag covers it: decrypting needs the same aad."""
    nonce = os.urandom(12)
    return base64.b64encode(nonce + AESGCM(key).encrypt(nonce, plaintext.encode(), aad)).decode()


def unseal(key: bytes, blob: str, aad: bytes = None) -> str:
    raw = base64.b64decode(blob)
    return AESGCM(key).decrypt(raw[:12], raw[12:], aad).decode()


def row_aad(row_id) -> bytes:
    """Bonus B5: what a bound card is tied to. The label keeps it from matching another column's AAD."""
    return f"customers:card_number:{int(row_id)}".encode()


def static_key() -> bytes:
    b64 = os.environ.get("DATA_KEY", "")
    if not b64:
        raise RuntimeError("static key not configured (no DATA_KEY)")
    key = base64.b64decode(b64)
    if len(key) != 32:
        raise RuntimeError(f"DATA_KEY must be 32 bytes, got {len(key)}")
    return key


# ---------------------------------------------------------------- Vault Transit client

class VaultError(Exception):
    pass


class Vault:
    """Just enough of the Vault HTTP API: Kubernetes auth login and four Transit calls."""

    def __init__(self):
        self.addr = os.environ.get("VAULT_ADDR", "http://vault.vault:8200").rstrip("/")
        self.role = os.environ.get("VAULT_ROLE", "ledgerly-app")
        self.auth_path = os.environ.get("VAULT_AUTH_PATH", "kubernetes")
        self.mount = os.environ.get("VAULT_TRANSIT_MOUNT", "transit")
        self.key = os.environ.get("VAULT_TRANSIT_KEY", "ledgerly-kek")
        self.jwt_path = os.environ.get("VAULT_JWT_PATH", "/var/run/secrets/vault/token")
        self._token, self._expires = None, 0.0
        self._lock = threading.Lock()
        self.calls = {}  # Vault calls made by this process, by operation

    def _call(self, path, body, auth=True):
        req = urllib.request.Request(
            f"{self.addr}/v1/{path}", data=json.dumps(body).encode(), method="POST",
            headers={"Content-Type": "application/json"})
        if auth:
            req.add_header("X-Vault-Token", self._login_if_needed())
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            raise VaultError(f"{path}: HTTP {e.code} {e.read().decode(errors='replace')[:200]}") from None
        except urllib.error.URLError as e:
            raise VaultError(f"{path}: {e.reason}") from None

    def _login_if_needed(self):
        with self._lock:
            if self._token and time.time() < self._expires - 60:
                return self._token
            with open(self.jwt_path) as f:
                jwt = f.read().strip()
            auth = self._call(f"auth/{self.auth_path}/login", {"role": self.role, "jwt": jwt}, auth=False)["auth"]
            self._token = auth["client_token"]
            self._expires = time.time() + auth["lease_duration"]
            log(f"logged in to Vault as role '{self.role}', token valid {auth['lease_duration']}s, "
                f"policies {auth.get('policies')}")
            return self._token

    def _count(self, op):
        self.calls[op] = self.calls.get(op, 0) + 1

    def new_dek(self):
        """Returns (plaintext DEK, wrapped DEK). Vault generates the key and wraps it with the KEK."""
        self._count("datakey")
        data = self._call(f"{self.mount}/datakey/plaintext/{self.key}", {"bits": 256})["data"]
        return base64.b64decode(data["plaintext"]), data["ciphertext"]

    def unwrap(self, wrapped):
        self._count("decrypt")
        data = self._call(f"{self.mount}/decrypt/{self.key}", {"ciphertext": wrapped})["data"]
        return base64.b64decode(data["plaintext"])

    def rewrap(self, wrapped):
        """Unwraps and re-wraps inside Vault with the latest KEK version. The DEK never leaves Vault."""
        self._count("rewrap")
        return self._call(f"{self.mount}/rewrap/{self.key}", {"ciphertext": wrapped})["data"]["ciphertext"]


class DekCache:
    """Bonus B2: reuse one DEK for up to max_rows rows or max_age seconds, whichever comes first
    (what the AWS Encryption SDK calls a caching CMM). Both limits must be > 0, or caching is off.

    Trade-off: 1 transit/datakey call per max_rows writes instead of 1 per write, but one leaked DEK
    now opens up to max_rows rows, and the plaintext DEK stays in this process's memory for up to
    max_age seconds instead of milliseconds. Only the HTTP service's writes use it."""

    def __init__(self, max_age, max_rows):
        self.max_age, self.max_rows = max_age, max_rows
        self._lock = threading.Lock()  # the writer thread and POST /customers write at the same time
        self._dek = self._wrapped = None
        self._born, self._used = 0.0, 0

    def enabled(self):
        return self.max_age > 0 and self.max_rows > 0

    def _expired(self):
        return time.monotonic() - self._born >= self.max_age

    def get(self):
        """Returns (plaintext DEK, wrapped DEK) to encrypt one more row with."""
        with self._lock:
            if self._dek is None or self._used >= self.max_rows or self._expired():
                self._dek, self._wrapped = vault().new_dek()
                self._born, self._used = time.monotonic(), 0
            self._used += 1
            return self._dek, self._wrapped

    def drop_expired_forever(self):
        """Background thread: forget an expired DEK on time, not only at the next write.
        (Python can't wipe the bytes; this drops the last reference so they can be reused.)"""
        while True:
            time.sleep(1)
            with self._lock:
                if self._dek is not None and self._expired():
                    self._dek = self._wrapped = None


DEK_CACHE = DekCache(DEK_CACHE_SECONDS, DEK_CACHE_MAX_ROWS)

_vault = None


def vault():
    global _vault
    if _vault is None:
        _vault = Vault()
    return _vault


def key_version(wrapped):
    return wrapped.split(":")[1] if wrapped and wrapped.startswith("vault:") else None


# ---------------------------------------------------------------- encrypt / decrypt a card

def encrypt_card(card, mode=None, cache=False, row_id=None):
    """Returns (stored card_number, enc, dek_wrapped). cache=True lets envelope mode reuse a cached DEK.
    With row_id, the ciphertext is bound to that row (bonus B5) and stored with the "r1:" prefix."""
    mode = mode or MODE
    if mode == "none":
        return card, "none", None
    aad = row_aad(row_id) if row_id is not None else None
    prefix = BOUND_PREFIX if aad else ""
    if mode == "static":
        return prefix + seal(static_key(), card, aad), "static", None
    if mode == "envelope":
        if cache and DEK_CACHE.enabled():
            dek, wrapped = DEK_CACHE.get()  # the cache keeps its own reference until a limit is hit
        else:
            dek, wrapped = vault().new_dek()
        stored = prefix + seal(dek, card, aad)  # still a fresh random nonce per value, also under a shared DEK
        del dek  # drop our reference right away; the plaintext DEK is never stored or logged
        return stored, "envelope", wrapped
    raise RuntimeError(f"unknown ENCRYPTION_MODE '{mode}'")


def card_key(enc, wrapped):
    """The key a stored card was encrypted with: the static key, or the row's DEK unwrapped by Vault."""
    if enc == "static":
        return static_key()
    if enc == "envelope":
        return vault().unwrap(wrapped)
    raise RuntimeError(f"unknown enc '{enc}'")


def decrypt_card(stored, enc, wrapped, row_id):
    """row_id is the id of the row the value was read from. A bound value only decrypts there."""
    if enc == "none":
        return stored
    if stored.startswith(BOUND_PREFIX):
        return unseal(card_key(enc, wrapped), stored[len(BOUND_PREFIX):], row_aad(row_id))
    if REQUIRE_ROW_BINDING:
        raise RuntimeError("card is not bound to its row, and REQUIRE_ROW_BINDING is on")
    return unseal(card_key(enc, wrapped), stored)


# ---------------------------------------------------------------- data

def fake_customer():
    first, last = random.choice(FIRST), random.choice(LAST)
    # 4000 0000 .... is a test card range; the numbers are random and not real
    card = "4000 " + " ".join(f"{random.randint(0, 9999):04d}" for _ in range(3))
    return f"{first} {last}", f"{first}.{last}{random.randint(1, 99)}@example.com".lower(), card


def insert_customer():
    name, email, card = fake_customer()
    with db() as conn:
        if BIND_TO_ROW and MODE != "none":
            # The AAD needs the id before the INSERT, so take it from the table's sequence first.
            # A failed encryption only leaves a gap in the ids.
            id_ = conn.execute("SELECT nextval(pg_get_serial_sequence('customers', 'id'))").fetchone()[0]
            stored, enc, wrapped = encrypt_card(card, cache=True, row_id=id_)
            conn.execute(
                "INSERT INTO customers (id, name, email, card_number, enc, dek_wrapped) "
                "VALUES (%s, %s, %s, %s, %s, %s)", (id_, name, email, stored, enc, wrapped))
        else:
            stored, enc, wrapped = encrypt_card(card, cache=True)
            id_ = conn.execute(
                "INSERT INTO customers (name, email, card_number, enc, dek_wrapped) "
                "VALUES (%s, %s, %s, %s, %s) RETURNING id",
                (name, email, stored, enc, wrapped)).fetchone()[0]
    log(f"wrote customer id={id_} enc={enc}" + (f" kek={key_version(wrapped)}" if wrapped else "")
        + (" bound" if stored.startswith(BOUND_PREFIX) else ""))
    return id_


def list_customers(limit, raw=False):
    with db() as conn:
        rows = conn.execute(
            "SELECT id, created_at, name, email, card_number, enc, dek_wrapped "
            "FROM customers ORDER BY id DESC LIMIT %s", (limit,)).fetchall()
    out = []
    for id_, created, name, email, stored, enc, wrapped in rows:
        item = {"id": id_, "created_at": created.isoformat(timespec="seconds"), "name": name,
                "email": email, "enc": enc}
        if raw:
            item.update(card_number=stored, dek_wrapped=wrapped)
        else:
            item["kek_version"] = key_version(wrapped)
            try:
                item["card_number"] = decrypt_card(stored, enc, wrapped, id_)
            except Exception as e:  # show the reason instead of failing the whole page
                item["card_number"], item["error"] = None, str(e) or type(e).__name__  # InvalidTag has no message
        out.append(item)
    return out


def stats():
    with db() as conn:
        by_enc = dict(conn.execute("SELECT enc, count(*) FROM customers GROUP BY enc").fetchall())
        by_ver = dict(conn.execute(
            "SELECT split_part(dek_wrapped, ':', 2), count(*) FROM customers "
            "WHERE enc = 'envelope' GROUP BY 1").fetchall())
        bound, unbound = conn.execute(
            "SELECT count(*) FILTER (WHERE card_number LIKE %s), count(*) FILTER (WHERE card_number NOT LIKE %s) "
            "FROM customers WHERE enc <> 'none'", (BOUND_PREFIX + "%", BOUND_PREFIX + "%")).fetchone()
    return {"mode": MODE, "rows": sum(by_enc.values()), "by_enc": by_enc,
            "by_kek_version": by_ver, "vault_calls_since_start": vault().calls if _vault else {},
            "dek_cache": ({"max_age_seconds": DEK_CACHE.max_age, "max_rows": DEK_CACHE.max_rows}
                          if DEK_CACHE.enabled() else "off"),
            "row_binding": {"bind_new_rows": BIND_TO_ROW, "required": REQUIRE_ROW_BINDING,
                            "bound_rows": bound, "unbound_rows": unbound}}


# ---------------------------------------------------------------- batch jobs

def reencrypt():
    """Rewrites every row that was written in another mode, using the current mode."""
    done = failed = 0
    with db() as conn:
        ids = [r[0] for r in conn.execute(
            "SELECT id FROM customers WHERE enc <> %s ORDER BY id", (MODE,)).fetchall()]
    log(f"reencrypt: {len(ids)} rows are not '{MODE}' yet")
    for id_ in ids:
        try:
            with db() as conn:
                stored, enc, wrapped = conn.execute(
                    "SELECT card_number, enc, dek_wrapped FROM customers WHERE id = %s", (id_,)).fetchone()
                keep_bound = BIND_TO_ROW or stored.startswith(BOUND_PREFIX)  # never unbind a bound row
                new = encrypt_card(decrypt_card(stored, enc, wrapped, id_), row_id=id_ if keep_bound else None)
                conn.execute("UPDATE customers SET card_number = %s, enc = %s, dek_wrapped = %s WHERE id = %s",
                             (*new, id_))
            done += 1
        except Exception as e:
            failed += 1
            log(f"reencrypt: id={id_} failed: {e}")
    log(f"reencrypt: done={done} failed={failed}")
    return failed == 0


def rewrap():
    """Re-wraps every envelope DEK under the latest KEK version. Customer ciphertext is untouched."""
    done = failed = 0
    last_id, batch = 0, int(os.environ.get("REWRAP_BATCH", "100"))
    while True:
        with db() as conn:
            rows = conn.execute(
                "SELECT id, dek_wrapped FROM customers WHERE enc = 'envelope' AND id > %s "
                "ORDER BY id LIMIT %s", (last_id, batch)).fetchall()
        if not rows:
            break
        for id_, wrapped in rows:
            try:
                new = vault().rewrap(wrapped)
                with db() as conn:
                    conn.execute("UPDATE customers SET dek_wrapped = %s WHERE id = %s AND dek_wrapped = %s",
                                 (new, id_, wrapped))
                done += 1
            except Exception as e:
                failed += 1
                log(f"rewrap: id={id_} failed: {e}")
            last_id = id_
        log(f"rewrap: progress done={done} failed={failed} last_id={last_id}")
    log(f"rewrap: done={done} failed={failed}")
    return failed == 0


def rekey(from_id, to_id):
    """Replaces the DEK of every envelope row with id in [from_id, to_id].

    Unlike rewrap, this changes the data key itself: the old DEK is unwrapped, the card is decrypted,
    then encrypted again under a fresh DEK, and both card_number and dek_wrapped are replaced.
    Use it when plaintext DEKs may have been exposed (rewrapping would keep the same DEK)."""
    done = failed = 0
    with db() as conn:
        ids = [r[0] for r in conn.execute(
            "SELECT id FROM customers WHERE enc = 'envelope' AND id BETWEEN %s AND %s ORDER BY id",
            (from_id, to_id)).fetchall()]
    log(f"rekey: {len(ids)} envelope rows with id {from_id}..{to_id}")
    for id_ in ids:
        try:
            with db() as conn:
                stored, wrapped = conn.execute(
                    "SELECT card_number, dek_wrapped FROM customers WHERE id = %s", (id_,)).fetchone()
                card = decrypt_card(stored, "envelope", wrapped, id_)
                # keep a bound row bound (and bind it if the app binds new rows)
                keep_bound = BIND_TO_ROW or stored.startswith(BOUND_PREFIX)
                new_stored, _, new_wrapped = encrypt_card(card, "envelope", row_id=id_ if keep_bound else None)
                conn.execute("UPDATE customers SET card_number = %s, dek_wrapped = %s WHERE id = %s AND dek_wrapped = %s",
                             (new_stored, new_wrapped, id_, wrapped))
            done += 1
        except Exception as e:
            failed += 1
            log(f"rekey: id={id_} failed: {e}")
    log(f"rekey: done={done} failed={failed}")
    return failed == 0


def bind():
    """Bonus B5: binds every encrypted row that is not bound yet to its own id.

    Same key (the row's DEK, or the static key), a new nonce, and the row's AAD; dek_wrapped is unchanged,
    so it needs transit/decrypt only, no new DEK. This locks in the pairing the row has now: a swap made
    before this runs can't be detected, it becomes permanent."""
    done = failed = 0
    last_id, batch = 0, int(os.environ.get("BIND_BATCH", "100"))
    while True:
        with db() as conn:
            rows = conn.execute(
                "SELECT id, card_number, enc, dek_wrapped FROM customers "
                "WHERE enc <> 'none' AND card_number NOT LIKE %s AND id > %s ORDER BY id LIMIT %s",
                (BOUND_PREFIX + "%", last_id, batch)).fetchall()
        if not rows:
            break
        for id_, stored, enc, wrapped in rows:
            try:
                key = card_key(enc, wrapped)
                new = BOUND_PREFIX + seal(key, unseal(key, stored), row_aad(id_))
                del key
                with db() as conn:  # only if nobody changed the row in the meantime
                    conn.execute("UPDATE customers SET card_number = %s WHERE id = %s AND card_number = %s",
                                 (new, id_, stored))
                done += 1
            except Exception as e:
                failed += 1
                log(f"bind: id={id_} failed: {e}")
            last_id = id_
        log(f"bind: progress done={done} failed={failed} last_id={last_id}")
    log(f"bind: done={done} failed={failed}")
    return failed == 0


# ---------------------------------------------------------------- HTTP API

class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body):
        data = json.dumps(body, indent=2).encode() + b"\n"
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        limit = min(int(parse_qs(url.query).get("limit", ["10"])[0]), 500)
        try:
            if url.path == "/healthz":
                return self._send(200, {"ok": True})
            if url.path == "/":
                return self._send(200, {
                    "service": "ledgerly", "mode": MODE,
                    "endpoints": {
                        "GET /customers?limit=N": "newest customers, card numbers decrypted by the app",
                        "GET /customers/raw?limit=N": "the same rows exactly as stored in Postgres",
                        "GET /stats": "row counts by encryption mode and KEK version",
                        "POST /customers": "write one more fake customer now"}})
            if url.path == "/customers":
                return self._send(200, list_customers(limit))
            if url.path == "/customers/raw":
                return self._send(200, list_customers(limit, raw=True))
            if url.path == "/stats":
                return self._send(200, stats())
            return self._send(404, {"error": "not found"})
        except Exception as e:
            return self._send(500, {"error": str(e)})

    def do_POST(self):
        if urlparse(self.path).path != "/customers":
            return self._send(404, {"error": "not found"})
        try:
            id_ = insert_customer()
            return self._send(201, {"id": id_})
        except Exception as e:
            return self._send(500, {"error": str(e)})

    def log_message(self, *args):  # keep the pod log for the writer and errors only
        pass


def writer():
    while True:
        try:
            insert_customer()
        except Exception as e:
            log(f"write failed: {e}")
        time.sleep(WRITE_INTERVAL)


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "serve"
    if MODE not in ("none", "static", "envelope"):
        sys.exit(f"ENCRYPTION_MODE must be none, static or envelope, not '{MODE}'")
    if REQUIRE_ROW_BINDING and not BIND_TO_ROW:
        sys.exit("REQUIRE_ROW_BINDING=true needs BIND_TO_ROW=true, or the app would refuse its own new rows")
    wait_for_db()
    if cmd == "bind":
        sys.exit(0 if bind() else 1)
    if cmd == "reencrypt":
        sys.exit(0 if reencrypt() else 1)
    if cmd == "rewrap":
        sys.exit(0 if rewrap() else 1)
    if cmd == "rekey":
        if len(sys.argv) != 4:
            sys.exit("usage: python app.py rekey FROM_ID TO_ID")
        sys.exit(0 if rekey(int(sys.argv[2]), int(sys.argv[3])) else 1)
    if cmd != "serve":
        sys.exit(__doc__)
    log(f"ledgerly starting: mode={MODE}, writing one customer every {WRITE_INTERVAL:g}s, port {PORT}")
    if MODE == "envelope" and DEK_CACHE.enabled():
        log(f"DEK cache on: one DEK for up to {DEK_CACHE.max_rows} rows or {DEK_CACHE.max_age:g}s")
        threading.Thread(target=DEK_CACHE.drop_expired_forever, daemon=True).start()
    if BIND_TO_ROW and MODE != "none":
        log("row binding on: new cards are bound to their row id"
            + (", rows that are not bound are refused" if REQUIRE_ROW_BINDING else ""))
    if WRITE_INTERVAL > 0:
        threading.Thread(target=writer, daemon=True).start()
    ThreadingHTTPServer(("", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
