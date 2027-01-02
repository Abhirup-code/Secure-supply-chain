"""Functional and security tests for the link shortener."""

import time

import pytest

from app.main import RateLimiter, client_key


def create(client, url):
    return client.post("/api/links", json={"url": url})


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.get_json() == {"status": "ok"}


def test_create_and_follow_link(client):
    r = create(client, "https://example.com/page")
    assert r.status_code == 201
    code = r.get_json()["code"]
    follow = client.get(f"/{code}")
    assert follow.status_code == 302
    assert follow.headers["Location"] == "https://example.com/page"


def test_hits_are_counted(client):
    code = create(client, "https://example.com").get_json()["code"]
    client.get(f"/{code}")
    client.get(f"/{code}")
    assert client.get(f"/api/links/{code}").get_json()["hits"] == 2


def test_unknown_code_returns_404(client):
    assert client.get("/doesnotexist").status_code == 404
    assert client.get("/api/links/doesnotexist").status_code == 404


def test_missing_url_rejected(client):
    assert client.post("/api/links", json={}).status_code == 400


@pytest.mark.parametrize(
    "bad_url",
    [
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "file:///etc/passwd",
        "ftp://example.com",
        "not a url",
        "https://",
    ],
)
def test_dangerous_or_invalid_urls_rejected(client, bad_url):
    r = create(client, bad_url)
    assert r.status_code == 400


def test_overlong_url_rejected(client):
    assert create(client, "https://example.com/" + "a" * 3000).status_code == 400


def test_sql_injection_attempt_is_harmless(client):
    code = create(client, "https://example.com").get_json()["code"]
    r = client.get("/api/links/' OR '1'='1")
    assert r.status_code == 404
    assert client.get(f"/api/links/{code}").status_code == 200


def test_codes_are_unique_and_unpredictable(client):
    codes = {create(client, "https://example.com").get_json()["code"] for _ in range(50)}
    assert len(codes) == 50
    assert all(len(c) >= 8 for c in codes)


def test_security_headers_on_every_response(client):
    for path in ["/health", "/doesnotexist"]:
        r = client.get(path)
        assert r.headers["X-Content-Type-Options"] == "nosniff"
        assert r.headers["X-Frame-Options"] == "DENY"
        assert "default-src 'none'" in r.headers["Content-Security-Policy"]


def test_delete_link(client):
    code = create(client, "https://example.com").get_json()["code"]
    assert client.delete(f"/api/links/{code}").status_code == 204
    assert client.get(f"/{code}").status_code == 404
    assert client.get(f"/api/links/{code}").status_code == 404


def test_delete_unknown_link_returns_404(client):
    assert client.delete("/api/links/doesnotexist").status_code == 404


@pytest.mark.parametrize(
    "internal_url",
    [
        "http://localhost/admin",
        "http://LOCALHOST:8080",
        "http://app.localhost/",
        "http://127.0.0.1/",
        "http://10.0.0.5/",
        "http://172.16.0.1/",
        "http://192.168.1.1/router",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/",
        "http://0.0.0.0/",
        "http://[::1]/",
    ],
)
def test_internal_and_private_addresses_rejected(client, internal_url):
    r = create(client, internal_url)
    assert r.status_code == 400
    assert "internal" in r.get_json()["error"]


def test_public_ip_and_domain_still_allowed(client):
    assert create(client, "https://8.8.8.8/").status_code == 201
    assert create(client, "https://example.com/path?q=1").status_code == 201


def test_rate_limit_blocks_after_limit(limited_client):
    for _ in range(3):
        assert create(limited_client, "https://example.com").status_code == 201
    r = create(limited_client, "https://example.com")
    assert r.status_code == 429
    assert int(r.headers["Retry-After"]) >= 1
    assert "rate limit" in r.get_json()["error"]


def test_rate_limit_does_not_affect_reads(limited_client):
    code = create(limited_client, "https://example.com").get_json()["code"]
    for _ in range(3):
        create(limited_client, "https://example.com")
    assert limited_client.get(f"/{code}").status_code == 302
    assert limited_client.get(f"/api/links/{code}").status_code == 200


def test_rate_limit_window_resets():
    limiter = RateLimiter(limit=1, window_seconds=0.05)
    assert limiter.check("1.2.3.4")[0] is True
    assert limiter.check("1.2.3.4")[0] is False
    time.sleep(0.06)
    assert limiter.check("1.2.3.4")[0] is True


def test_rate_limit_is_per_client():
    limiter = RateLimiter(limit=1)
    assert limiter.check("1.1.1.1")[0] is True
    assert limiter.check("2.2.2.2")[0] is True
    assert limiter.check("1.1.1.1")[0] is False


@pytest.mark.parametrize("body", ["1", "[]", '"https://example.com"', "null", "true", "{bad json", ""])
def test_body_that_is_not_a_json_object_is_rejected(client, body):
    # Regression test for a crash found by fuzzing (fuzz/fuzz_links.py)
    r = client.post("/api/links", data=body, content_type="application/json")
    assert r.status_code == 400


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com\u2100",
        "https://evil.com\uff03@bank.com",
        "http://[::1",
        "https://example.com:e/",
        "https://example.com:99999/",
    ],
)
def test_url_that_cannot_be_parsed_is_rejected(client, url):
    # Regression test for a crash found by fuzzing (fuzz/fuzz_links.py)
    assert create(client, url).status_code == 400


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/a\nSet-Cookie: x=1",
        "https://example.com/a\r\nb",
        "https://exa\tmple.com",
        "https://example.com/\x00",
        "https://example.com/\x7f",
        "https://metadata.google.inter\nnal",
    ],
)
def test_url_with_control_characters_is_rejected(client, url):
    # Regression test for broken redirects / header injection found by fuzzing
    assert create(client, url).status_code == 400


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost\u3002",  # ideographic full stop
        "http://\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54",  # full-width "localhost"
        "http://\uff11\uff12\uff17.0.0.1/",  # full-width digits for 127.0.0.1
        "http://169.254.169.254\u3002/latest/meta-data",  # cloud metadata with a Unicode dot
        "https://localhost\uffff",  # not a valid hostname at all
    ],
)
def test_unicode_lookalike_internal_hosts_are_rejected(client, url):
    # Regression test for an internal-address blocklist bypass found by fuzzing
    assert create(client, url).status_code == 400


def test_international_domain_names_still_work(client):
    assert create(client, "https://b\u00fccher.example/").status_code == 201


@pytest.mark.parametrize(
    "host",
    [
        "2130706433",  # 127.0.0.1 as one number
        "0x7f000001",
        "0x7F.1",
        "0177.0.0.1",  # octal
        "127.1",
        "10.1",
        "192.168.257",
        "2852039166",  # 169.254.169.254, the cloud metadata service
        "0xa9fe.0xa9fe",
        "0",
        "127.1.",
        "1.2.3.4.5",  # ends in a number, so a browser refuses it
        "256.1.1.1",
        "4294967296",
        "08.1.1.1",
    ],
)
def test_other_ways_to_write_an_internal_ipv4_address_are_rejected(client, host):
    """A browser opens 127.0.0.1 for most of these. They were stored, because only the usual
    four decimal numbers were recognized as an address."""
    assert create(client, f"http://{host}/").status_code == 400


@pytest.mark.parametrize("host", ["134744072", "8.8.2056", "0x08.8.8.8", "1password.com", "example.0x.com"])
def test_public_addresses_and_names_with_numbers_still_work(client, host):
    assert create(client, f"http://{host}/").status_code == 201


@pytest.mark.parametrize(
    "host",
    ["100.100.100.200", "100.64.0.1", "100.127.255.254", "[fec0::1]", "[fd00:ec2::254]", "[::ffff:10.0.0.1]"],
)
def test_ranges_that_are_not_on_the_public_internet_are_rejected(client, host):
    assert create(client, f"http://{host}/latest/meta-data").status_code == 400


def test_the_neighbours_of_a_blocked_range_are_allowed(client):
    for host in ("100.63.255.255", "100.128.0.1", "[2606:4700:4700::1111]"):
        assert create(client, f"http://{host}/").status_code == 201


@pytest.mark.parametrize(
    "host",
    [
        "ip-10-0-0-5.ec2.internal",
        "vm.c.my-project.internal",
        "METADATA.GOOGLE.INTERNAL.",
        "links.links.svc.cluster.local",
        "printer.local",
        "router.home.arpa",
    ],
)
def test_names_for_private_networks_are_rejected(client, host):
    assert create(client, f"http://{host}/").status_code == 400


def test_a_name_that_only_contains_a_private_ending_is_allowed(client):
    for host in ("internal.example.com", "mylocal.com", "notinternal.net"):
        assert create(client, f"https://{host}/").status_code == 201


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost\\@example.com/",
        "http://127.0.0.1\\.example.com/",
        "https:\\\\example.com",
        "https://example.com/a\\b",
    ],
)
def test_url_with_a_backslash_is_rejected(client, url):
    """The first two read as example.com here and as an internal host in a browser."""
    assert create(client, url).status_code == 400


def test_an_encoded_backslash_is_fine(client):
    assert create(client, "https://example.com/a%5Cb").status_code == 201


@pytest.mark.parametrize(
    "url", ["https://bank.com@evil.example/", "https://user:secret@example.com/", "https://@example.com/"]
)
def test_url_with_a_username_or_password_is_rejected(client, url):
    r = create(client, url)
    assert r.status_code == 400
    assert "username" in r.get_json()["error"]


def test_an_at_sign_after_the_host_is_fine(client):
    assert create(client, "https://example.com/@user?mail=a@b.example").status_code == 201


@pytest.mark.parametrize("url", ["https://example.com/\ud83d", "https://example.com/?q=\udc00"])
def test_url_with_half_a_character_is_rejected(client, url):
    """Valid JSON that cannot be written as UTF-8. It reached the database and was a 500."""
    assert create(client, url).status_code == 400


def test_a_whole_emoji_still_works(client):
    assert create(client, "https://example.com/\U0001f525").status_code == 201


def test_a_head_request_is_not_a_hit(client):
    """Link checkers and chat previews ask with HEAD. Each one counted as a visitor."""
    code = create(client, "https://example.com").get_json()["code"]
    assert client.head(f"/{code}").headers["Location"] == "https://example.com"
    assert client.get(f"/api/links/{code}").get_json()["hits"] == 0


def test_rate_limiter_forgets_old_clients():
    limiter = RateLimiter(limit=1, window_seconds=0.05)
    for n in range(500):
        limiter.check(f"client-{n}")
    time.sleep(0.06)
    limiter.check("someone-new")
    assert list(limiter._hits) == ["someone-new"]


def test_forgetting_old_clients_does_not_free_a_current_one():
    limiter = RateLimiter(limit=1, window_seconds=0.2)
    limiter.check("old")
    time.sleep(0.12)
    assert limiter.check("current")[0] is True
    time.sleep(0.1)  # the old window is over, the current one is not
    assert limiter.check("current")[0] is False


def test_rate_limit_covers_a_whole_ipv6_network(limited_client):
    """Three requests are allowed. Changing address inside one /64 used to start again each time."""
    statuses = [
        limited_client.post(
            "/api/links",
            json={"url": "https://example.com"},
            environ_overrides={"REMOTE_ADDR": f"2001:db8:0:1::{n:x}"},
        ).status_code
        for n in range(1, 5)
    ]
    assert statuses == [201, 201, 201, 429]


def test_what_the_rate_limit_counts_by():
    assert client_key("203.0.113.7") == "203.0.113.7"
    assert client_key("::ffff:203.0.113.7") == "203.0.113.7"
    assert client_key("2001:db8:0:1::5") == client_key("2001:db8:0:1:ffff::9")
    assert client_key("2001:db8:0:1::5") != client_key("2001:db8:0:2::5")
    assert client_key(None) == "unknown"


def test_every_error_is_json(client):
    for method, path, status in [
        ("get", "/doesnotexist", 404),
        ("get", "/no/such/page", 404),
        ("put", "/api/links", 405),
        ("get", "/api/links", 405),
    ]:
        r = getattr(client, method)(path)
        assert r.status_code == status
        assert r.get_json()["error"]
    assert "POST" in client.put("/api/links").headers["Allow"]


def test_a_crash_says_nothing_about_the_cause(client, monkeypatch):
    client.application.config.update(TESTING=False, PROPAGATE_EXCEPTIONS=False)
    monkeypatch.setattr("app.main.is_internal_host", lambda host: 1 / 0)
    r = create(client, "https://example.com")
    assert r.status_code == 500
    assert "division" not in r.get_data(as_text=True)
    assert r.get_json()["error"]


def test_a_huge_body_is_refused_before_it_is_read(client):
    """30 MB was read and parsed to find out that the URL in it was too long."""
    r = create(client, "https://example.com/" + "a" * 100_000)
    assert r.status_code == 413
    assert r.get_json()["error"]


def test_the_longest_url_fits_however_it_is_escaped(client):
    url = "https://example.com/" + "\U0001f525" * (2048 - 20)
    assert len(url) == 2048
    assert create(client, url).status_code == 201
