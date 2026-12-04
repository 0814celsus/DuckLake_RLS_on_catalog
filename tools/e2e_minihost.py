# /// script
# requires-python = ">=3.11"
# dependencies = ["websockets>=13"]
# ///
"""End-to-end test of the DuckLake RLS through miniHost, as real Keycloak users.

For each user: log in to miniHost through Keycloak (as a browser would), open
the app `ducklake-rls`, and read its result over Shiny's websocket. That is the
same path a browser takes, so it covers the whole chain: Keycloak login ->
miniHost keeps the token -> forwardAuth puts it in X-Platform-Access-Token ->
the app's Shiny session -> DuckDB postgres_scanner (OAUTHBEARER) ->
pg_oauth_keycloak -> the RLS policies on the DuckLake catalog.

    uv run tools/e2e_minihost.py                 # every user in .env
    uv run tools/e2e_minihost.py alice --json    # one user, full JSON result

Passwords come from .env in the project root, one `user=password` per line
(git-ignored, chmod 600). They are never printed.
"""

import argparse
import asyncio
import html
import http.cookiejar
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import websockets

BASE = "https://minihost.strigo.lab"
PROJECT = "ducklake-rls"
ROOT = Path(__file__).resolve().parent.parent
# the host's bundle trusts miniHost's local CA and the FreeIPA CA (Keycloak)
CTX = ssl.create_default_context(cafile="/etc/ssl/certs/ca-certificates.crt")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Browser:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar), urllib.request.HTTPSHandler(context=CTX), NoRedirect())

    def open(self, url, data=None):
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        req = urllib.request.Request(url, data=body, headers={"Accept": "text/html"})
        try:
            with self.opener.open(req, timeout=60) as r:
                return r.status, r.headers, r.read().decode(errors="replace"), r.url
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read().decode(errors="replace"), url

    def follow(self, url, data=None, max_hops=15):
        status, headers, body, _ = self.open(url, data)
        for _ in range(max_hops):
            if status not in (301, 302, 303, 307) or "Location" not in headers:
                break
            url = urllib.parse.urljoin(url, headers["Location"])
            status, headers, body, _ = self.open(url)
        return status, headers, body, url

    def cookie_header(self, host):
        return "; ".join(f"{c.name}={c.value}" for c in self.jar if host.endswith(c.domain.lstrip(".")))


def keycloak_login(b: Browser, user: str, password: str) -> str:
    """Log in to miniHost through Keycloak; returns the URL we end up on."""
    app_url = f"{BASE}/apps/{PROJECT}/"
    _, _, page, url = b.follow(f"{BASE}/auth/oidc/login?next=" + urllib.parse.quote(f"/apps/{PROJECT}/", safe=""))
    # realms with Kerberos first answer with a page that auto-submits to the password form
    m = re.search(r'<FORM METHOD="POST" ACTION="([^"]+)"', page, re.IGNORECASE)
    if "kc-form-login" not in page and m:
        _, _, page, url = b.follow(urllib.parse.urljoin(url, html.unescape(m.group(1))), {})
    m = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', page)
    if not m:
        raise RuntimeError(f"no Keycloak login form at {url}")
    status, _, page, url = b.follow(urllib.parse.urljoin(url, html.unescape(m.group(1))),
                                    {"username": user, "password": password, "credentialId": ""})
    if "kc-form-login" in page:
        err = re.search(r'id="input-error"[^>]*>\s*([^<]+)', page)
        raise RuntimeError(f"Keycloak refused the login: {err.group(1).strip() if err else 'see page'}")
    # The app may not be running: the control plane then shows "Starting…" until it is.
    deadline = time.time() + 180
    while "shiny" not in page.lower() and time.time() < deadline:
        time.sleep(3)
        status, _, page, url = b.follow(app_url)
    if "shiny" not in page.lower():
        raise RuntimeError(f"the app didn't come up (HTTP {status} at {url})")
    return url


async def shiny_result(b: Browser, timeout=120) -> dict:
    """Open the app's websocket like shiny.js does and wait for output result_json."""
    host = urllib.parse.urlsplit(BASE).hostname
    uri = f"wss://{host}/apps/{PROJECT}/websocket/"
    async with websockets.connect(uri, ssl=CTX, additional_headers={"Cookie": b.cookie_header(host)},
                                  max_size=2**24, open_timeout=30) as ws:
        await ws.send(json.dumps({"method": "init", "data": {
            ".clientdata_url_hostname": host, ".clientdata_url_pathname": f"/apps/{PROJECT}/",
            ".clientdata_url_protocol": "https:", ".clientdata_url_search": "",
            ".clientdata_output_result_json_hidden": False}}))
        deadline = time.time() + timeout
        while time.time() < deadline:
            msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=deadline - time.time()))
            if "result_json" in (msg.get("errors") or {}):
                raise RuntimeError(f"result_json failed: {msg['errors']['result_json']}")
            values = msg.get("values") or {}
            if "result_json" in values:
                return json.loads(values["result_json"])
    raise TimeoutError("no result_json from the app")


def read_users(path: Path) -> dict[str, str]:
    users = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = (s.strip() for s in line.split("=", 1))
            if not k.lower().startswith("kc_"):   # kc_admin_user etc. are not test users
                users[k] = v
    return users


def table(rows, cols):
    if not rows:
        return "    (none)"
    w = {c: max(len(c), *(len(str(r.get(c, ""))) for r in rows)) for c in cols}
    out = ["    " + "  ".join(c.ljust(w[c]) for c in cols)]
    out += ["    " + "  ".join(str(r.get(c, "")).ljust(w[c]) for c in cols) for r in rows]
    return "\n".join(out)


def report(user: str, res: dict) -> None:
    print(f"\n=== {user}: {'ok' if res.get('ok') else 'FAILED'}")
    if res.get("error"):
        print("  error:", res["error"])
    t = res.get("token") or {}
    for k in ("preferred_username", "aud", "azp", "scope", "resource_access", "groups", "realm_roles",
              "department", "expires_in_seconds"):
        if k in t:
            print(f"  token {k}: {t[k]}")
    for s in res.get("pg_session") or []:
        print(f"  PostgreSQL: current_user={s.get('current_user')} system_user={s.get('system_user')}")
    print("  principals:")
    pr = res.get("principals") or []
    print(table(pr, list(pr[0].keys())) if pr else "    (none)")
    print("  visible objects:")
    print(table(res.get("objects") or [], ["object", "kind", "rows", "columns"]))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("users", nargs="*", help="default: every user in .env")
    ap.add_argument("--env", default=str(ROOT / ".env"))
    ap.add_argument("--json", action="store_true", help="print the full result as JSON")
    args = ap.parse_args()
    passwords = read_users(Path(args.env))
    users = args.users or sorted(passwords)
    failed = 0
    for user in users:
        if user not in passwords:
            print(f"\n=== {user}: no password in {args.env}")
            failed += 1
            continue
        b = Browser()
        try:
            keycloak_login(b, user, passwords[user])
            res = asyncio.run(shiny_result(b))
        except Exception as e:  # noqa: BLE001
            print(f"\n=== {user}: FAILED: {e}")
            failed += 1
            continue
        if args.json:
            print(json.dumps(res, indent=2))
        report(user, res)
        failed += not res.get("ok")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
