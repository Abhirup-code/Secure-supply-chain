"""secure-supply-chain: a small link shortener built to demonstrate a secure delivery pipeline.

Security choices in the app itself:
- Only http and https URLs are accepted, which blocks javascript: and data: links
  (stored XSS / open redirect abuse).
- Short codes come from the `secrets` module, so they cannot be guessed.
- All SQL uses parameterized queries (no string formatting), which prevents SQL injection.
- Security headers are added to every response, and debug mode is never enabled.
- Creating and deleting links needs an API key. Only SHA-256 hashes of the keys are
  configured (API_KEY_HASHES or API_KEY_HASHES_FILE), keys are compared in constant time, and failed attempts
  count toward the rate limit. With no keys configured, writes are refused (fail closed).
"""

import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import sqlite3
import threading
import time
from urllib.parse import urlparse

from flask import Flask, abort, g, jsonify, redirect, request
from werkzeug.exceptions import HTTPException

MAX_URL_LENGTH = 2048
# The longest URL, every character written as a \\uXXXX pair (12 bytes), and room for the JSON.
MAX_BODY_BYTES = 32 * 1024
ALLOWED_SCHEMES = {"http", "https"}
# Endings that only mean something inside a private network. .internal is reserved for that use, and
# cloud providers put instance names under it; .local is for devices on the same network.
BLOCKED_SUFFIXES = (".localhost", ".internal", ".local", ".home.arpa")
BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain"}
MAX_API_KEY_LENGTH = 256
_NUMBER = re.compile(r"[0-9]+|0[xX][0-9a-fA-F]*")
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")


def hash_api_key(key):
    """SHA-256 of an API key. Keys are long random strings, so a fast hash is enough."""
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def parse_api_key_hashes(value):
    """Parse SHA-256 hex digests separated by commas or newlines, and fail fast on a typo."""
    hashes = [h.strip().lower() for h in re.split(r"[,\s]+", value or "") if h.strip()]
    for h in hashes:
        if not _SHA256_HEX.fullmatch(h):
            raise ValueError("API_KEY_HASHES must be comma-separated SHA-256 hex digests")
    return hashes


def _ipv4_part(text):
    """One number of an IPv4 address the way browsers read it: 127, 0177, or 0x7f."""
    if text.lower().startswith("0x"):
        return int(text[2:] or "0", 16)
    return int(text, 8 if len(text) > 1 and text.startswith("0") else 10)


def parse_ip(host):
    """The address a browser would connect to for this host, or None if it is a name.

    Browsers accept more than four decimal numbers: http://2130706433, http://0x7f.1, and
    http://127.1 all open 127.0.0.1. Raises ValueError for a host that ends in a number but is
    not an address, which browsers refuse too.
    """
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        parts = host.split(".")
        if not _NUMBER.fullmatch(parts[-1]):
            return None
    if len(parts) > 4:
        raise ValueError("not an IPv4 address")
    *first, last = (_ipv4_part(p) for p in parts)
    # The last number fills every byte that is left, so 127.1 is 127.0.0.1.
    if any(n > 255 for n in first) or last >= 256 ** (4 - len(first)):
        raise ValueError("not an IPv4 address")
    return ipaddress.IPv4Address(sum(n << (24 - 8 * i) for i, n in enumerate(first)) + last)


def is_internal_host(hostname):
    """Return True if a link points at a loopback, private, link-local, or reserved address.

    This stops short links being used to send people to internal systems or the cloud
    metadata service (169.254.169.254). Hostnames are not resolved; only names and IP
    literals are checked, including the short, octal, and hex forms of an IPv4 address.
    """
    host = (hostname or "").strip(".").lower()
    if host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_SUFFIXES):
        return True
    try:
        ip = parse_ip(host)
    except ValueError:
        return True  # a number that is not an address leads nowhere useful, so refuse it
    if ip is None:
        return False
    # is_global is the strict test: it also leaves out 100.64.0.0/10, the range shared inside
    # provider networks, where Alibaba Cloud keeps its metadata service (100.100.100.200).
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or getattr(ip, "is_site_local", False)
        or ip.is_multicast
        or ip.is_unspecified
    )


class RateLimiter:
    """Fixed-window rate limiter kept in memory, keyed by client IP.

    Each gunicorn worker keeps its own counts, so the effective limit is per worker.
    That is enough to stop simple abuse in a demo; a shared store such as Redis would
    be used in production.
    """

    def __init__(self, limit, window_seconds=60):
        self.limit = limit
        self.window = window_seconds
        self._hits = {}
        self._swept = time.monotonic()
        self._lock = threading.Lock()

    def check(self, key):
        """Record a request and return (allowed, seconds_until_reset)."""
        now = time.monotonic()
        with self._lock:
            if now - self._swept >= self.window:
                # Forget clients whose window is over. Nothing was ever removed before, so every
                # address that had written once stayed in memory until the process ended.
                self._hits = {k: hit for k, hit in self._hits.items() if now - hit[0] < self.window}
                self._swept = now
            start, count = self._hits.get(key, (now, 0))
            if now - start >= self.window:
                start, count = now, 0
            count += 1
            self._hits[key] = (start, count)
            retry_after = max(1, int(self.window - (now - start)))
            return count <= self.limit, retry_after


def client_key(address):
    """What the rate limit counts by: an IPv4 address, or the /64 network of an IPv6 one.

    One IPv6 customer gets at least a /64, which is 2**64 addresses, so a limit on single
    addresses is no limit to them.
    """
    try:
        ip = ipaddress.ip_address(address or "")
    except ValueError:
        return "unknown"
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip) if ip.version == 4 else str(ipaddress.ip_network((int(ip), 64), strict=False))


def load_api_key_hashes_setting():
    """Read key hashes from the file in API_KEY_HASHES_FILE (for example a mounted Kubernetes
    Secret), or else from API_KEY_HASHES. A missing file means no keys: writes are refused."""
    path = os.environ.get("API_KEY_HASHES_FILE")
    if path:
        try:
            with open(path, encoding="utf-8") as f:
                return f.read()
        except FileNotFoundError:
            return ""
    return os.environ.get("API_KEY_HASHES", "")


def create_app(db_path=None, rate_limit=None, api_key_hashes=None):
    app = Flask(__name__)
    app.config["DB_PATH"] = db_path or os.environ.get("DB_PATH", "/data/links.db")
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_BYTES
    limit = rate_limit if rate_limit is not None else int(os.environ.get("RATE_LIMIT_PER_MINUTE", "30"))
    limiter = RateLimiter(limit=limit)
    if api_key_hashes is None:
        key_hashes = parse_api_key_hashes(load_api_key_hashes_setting())
    else:
        key_hashes = parse_api_key_hashes(",".join(api_key_hashes))

    def has_valid_api_key():
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        token = token.strip()
        if scheme.lower() != "bearer" or not token or len(token) > MAX_API_KEY_LENGTH:
            return False
        digest = hash_api_key(token)
        # Check every configured key so the time taken does not reveal which one matched.
        matched = False
        for expected in key_hashes:
            matched |= hmac.compare_digest(digest, expected)
        return matched

    def rate_limited_or_unauthorized():
        """Return an error response if the request is over the rate limit or has no valid key."""
        allowed, retry_after = limiter.check(client_key(request.remote_addr))
        if not allowed:
            resp = jsonify(error="rate limit exceeded, try again later")
            resp.status_code = 429
            resp.headers["Retry-After"] = str(retry_after)
            return resp
        if not has_valid_api_key():
            resp = jsonify(error="a valid API key is required (Authorization: Bearer <key>)")
            resp.status_code = 401
            resp.headers["WWW-Authenticate"] = 'Bearer realm="links"'
            return resp
        return None

    @app.errorhandler(HTTPException)
    def http_error(error):
        # Keep the original response for its headers, such as Allow on a 405.
        resp = error.get_response()
        resp.data = jsonify(error=error.description).data
        resp.content_type = "application/json"
        return resp

    def get_db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DB_PATH"])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close_db(_exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    with app.app_context():
        get_db().execute(
            "CREATE TABLE IF NOT EXISTS links ("
            "code TEXT PRIMARY KEY, url TEXT NOT NULL, hits INTEGER NOT NULL DEFAULT 0)"
        )
        get_db().commit()

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return resp

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    @app.post("/api/links")
    def create_link():
        denied = rate_limited_or_unauthorized()
        if denied is not None:
            return denied
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            # Valid JSON that is not an object (a number, list, or string) used to crash here.
            # Found by the Atheris fuzz test.
            return jsonify(error="request body must be a JSON object"), 400
        url = str(data.get("url", "")).strip()
        if not url:
            return jsonify(error="url is required"), 400
        if len(url) > MAX_URL_LENGTH:
            return jsonify(error="url too long"), 400
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in url):
            # Half of an emoji ("\\ud83d" on its own) is valid JSON and cannot be stored as UTF-8.
            return jsonify(error="url must be valid Unicode"), 400
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
            # Control characters (newline, tab, NUL, ...) enable header injection and parser
            # confusion, and broke the redirect for stored links. Found by the Atheris fuzz test.
            return jsonify(error="url must not contain control characters"), 400
        if "\\" in url:
            # Browsers read a backslash as a slash and Python does not, so the two disagree about
            # where the host ends: http://localhost\\@example.com opens localhost.
            return jsonify(error="url must not contain a backslash"), 400
        try:
            parsed = urlparse(url)
            # Check the hostname the way browsers and DNS will see it. IDNA normalization turns
            # look-alikes such as "localhost。" (ideographic full stop), full-width "ｌｏｃａｌｈｏｓｔ",
            # or "１２７.0.0.1" into their ASCII form, so they cannot slip past the internal-host
            # check. Found by the Atheris fuzz test.
            hostname = (parsed.hostname or "").encode("idna").decode("ascii")
            _ = parsed.port  # raises for a port that is not a number from 0 to 65535
        except ValueError:
            # urlparse raises for hostnames with characters that normalize into URL syntax
            # (for example "℀" becomes "a/c") and for bad ports; the IDNA codec raises for
            # invalid hostnames.
            return jsonify(error="invalid URL"), 400
        if parsed.scheme.lower() not in ALLOWED_SCHEMES or not parsed.netloc:
            return jsonify(error="only http and https URLs are allowed"), 400
        if "@" in parsed.netloc:
            # https://bank.com@evil.example goes to evil.example. Behind a short link nobody sees
            # that coming, and a real password in a link would be public through the stats page.
            return jsonify(error="url must not contain a username or password"), 400
        if is_internal_host(hostname):
            return jsonify(error="links to internal or private addresses are not allowed"), 400
        db = get_db()
        for _ in range(5):
            code = secrets.token_urlsafe(6)
            try:
                db.execute("INSERT INTO links (code, url) VALUES (?, ?)", (code, url))
                db.commit()
                return jsonify(code=code, url=url, short=f"/{code}"), 201
            except sqlite3.IntegrityError:
                continue
        return jsonify(error="could not allocate a code"), 503

    @app.get("/api/links/<code>")
    def link_stats(code):
        row = get_db().execute("SELECT code, url, hits FROM links WHERE code = ?", (code,)).fetchone()
        if row is None:
            return jsonify(error="not found"), 404
        return jsonify(dict(row))

    @app.delete("/api/links/<code>")
    def delete_link(code):
        denied = rate_limited_or_unauthorized()
        if denied is not None:
            return denied
        db = get_db()
        cur = db.execute("DELETE FROM links WHERE code = ?", (code,))
        db.commit()
        if cur.rowcount == 0:
            return jsonify(error="not found"), 404
        return "", 204

    @app.get("/<code>")
    def follow(code):
        db = get_db()
        row = db.execute("SELECT url FROM links WHERE code = ?", (code,)).fetchone()
        if row is None:
            abort(404)
        if request.method == "GET":  # Flask sends HEAD here too, and that is a check, not a visit
            db.execute("UPDATE links SET hits = hits + 1 WHERE code = ?", (code,))
            db.commit()
        return redirect(row["url"], code=302)

    return app
