"""Recreate Keycloak's built-in `roles` client scope after it was deleted.

Deleting the realm's `roles` scope removes realm and client roles from every
token of every client. This puts it back exactly as Keycloak creates it (three
mappers: realm roles, client roles, audience resolve), makes it a realm default
again, and re-attaches it as a Default scope to every OpenID Connect client.

Except `platform` (miniHost): its tokens must keep a single audience
(postgres-validator), or pg_oauth_keycloak rejects them (azp rule). The
"audience resolve" mapper of `roles` would add `account`. `platform` gets a
plain realm-roles mapper of its own instead.

    python3 tools/keycloak_restore_roles.py            # show the plan, change nothing
    python3 tools/keycloak_restore_roles.py --apply    # do it

Admin login from .env (kc_admin_user, kc_admin_pw: the user you log in to the
admin console with, realm master), never printed.
"""

import argparse
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

KC = "https://sso-01.strigo.lab:8443"
SKIP = {"platform"}          # keep single-audience tokens for PostgreSQL
CTX = ssl.create_default_context(cafile="/etc/ssl/certs/ca-certificates.crt")
ENV = Path(__file__).resolve().parent.parent / ".env"

ROLES_SCOPE = {  # Keycloak's built-in definition
    "name": "roles",
    "description": "OpenID Connect scope for add user roles to the access token",
    "protocol": "openid-connect",
    "attributes": {"include.in.token.scope": "false", "display.on.consent.screen": "true",
                   "consent.screen.text": "${rolesScopeConsentText}"},
    "protocolMappers": [
        {"name": "realm roles", "protocol": "openid-connect",
         "protocolMapper": "oidc-usermodel-realm-role-mapper", "consentRequired": False,
         "config": {"user.attribute": "foo", "access.token.claim": "true", "introspection.token.claim": "true",
                    "claim.name": "realm_access.roles", "jsonType.label": "String", "multivalued": "true"}},
        {"name": "client roles", "protocol": "openid-connect",
         "protocolMapper": "oidc-usermodel-client-role-mapper", "consentRequired": False,
         "config": {"user.attribute": "foo", "access.token.claim": "true", "introspection.token.claim": "true",
                    "claim.name": "resource_access.${client_id}.roles", "jsonType.label": "String",
                    "multivalued": "true"}},
        {"name": "audience resolve", "protocol": "openid-connect",
         "protocolMapper": "oidc-audience-resolve-mapper", "consentRequired": False,
         "config": {"access.token.claim": "true", "introspection.token.claim": "true"}},
    ],
}
# for `platform`: realm roles without the audience resolve (miniHost reads realm roles)
PLATFORM_MAPPER = {
    "name": "realm roles", "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-realm-role-mapper",
    "consentRequired": False,
    "config": {"access.token.claim": "true", "id.token.claim": "true", "userinfo.token.claim": "true",
               "introspection.token.claim": "true", "claim.name": "realm_access.roles",
               "jsonType.label": "String", "multivalued": "true"},
}


def env() -> dict:
    out = {}
    for line in ENV.read_text().splitlines():
        if "=" in line and not line.strip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


class Admin:
    def __init__(self, realm: str):
        self.realm = realm
        e = env()
        if not e.get("kc_admin_user") or not e.get("kc_admin_pw"):
            sys.exit(f"add kc_admin_user=... and kc_admin_pw=... to {ENV} (the admin console login)")
        for login_realm in ("master", realm):
            status, tok = self._call("POST", f"{KC}/realms/{login_realm}/protocol/openid-connect/token", form={
                "grant_type": "password", "client_id": "admin-cli",
                "username": e["kc_admin_user"], "password": e["kc_admin_pw"]})
            if status == 200:
                self.token = tok["access_token"]
                print(f"logged in as the admin user via realm {login_realm}")
                return
            print(f"admin login via realm {login_realm}: HTTP {status} {tok}")
        sys.exit("no admin login: check kc_admin_user / kc_admin_pw in .env")

    def _call(self, method, url, body=None, form=None, token=None):
        headers, data = {}, None
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
        elif body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, context=CTX, timeout=30) as r:
                raw = r.read()
                return r.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, raw.decode(errors="replace")[:300]

    def __call__(self, method, path, body=None):
        status, resp = self._call(method, f"{KC}/admin/realms/{self.realm}{path}", body=body, token=self.token)
        if status >= 400:
            sys.exit(f"{method} {path}: HTTP {status} {resp}")
        return resp


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--realm", default="strigo")
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()
    kc = Admin(args.realm)
    do = args.apply

    scope = next((s for s in kc("GET", "/client-scopes") if s["name"] == "roles"), None)
    if scope:
        print(f"scope roles: exists ({[m['name'] for m in scope.get('protocolMappers', [])]})")
        # recreated by hand: add whatever built-in mapper is missing (matched by type)
        have = {m["protocolMapper"] for m in scope.get("protocolMappers", [])}
        for m in ROLES_SCOPE["protocolMappers"]:
            if m["protocolMapper"] not in have:
                print(f"scope roles: add missing mapper '{m['name']}' ({m['protocolMapper']})")
                if do:
                    kc("POST", f"/client-scopes/{scope['id']}/protocol-mappers/models", m)
    else:
        print("scope roles: missing -> create it with realm roles, client roles, audience resolve")
        if do:
            kc("POST", "/client-scopes", ROLES_SCOPE)
            scope = next(s for s in kc("GET", "/client-scopes") if s["name"] == "roles")

    if scope or do:
        defaults = {s["name"] for s in kc("GET", "/default-default-client-scopes")}
        if "roles" not in defaults:
            print("realm default scopes: add roles (applies to clients created later)")
            if do:
                kc("PUT", f"/default-default-client-scopes/{scope['id']}")

    for c in sorted(kc("GET", "/clients?max=1000"), key=lambda c: c["clientId"]):
        if c.get("protocol", "openid-connect") != "openid-connect":
            continue
        name = c["clientId"]
        if name in SKIP:
            mappers = kc("GET", f"/clients/{c['id']}/protocol-mappers/models")
            if any(m.get("config", {}).get("claim.name") == "realm_access.roles" for m in mappers):
                print(f"client {name}: keeps no roles scope; already has a realm roles mapper")
            else:
                print(f"client {name}: keeps no roles scope; add its own realm roles mapper (single audience stays)")
                if do:
                    kc("POST", f"/clients/{c['id']}/protocol-mappers/models", PLATFORM_MAPPER)
            continue
        current = {s["name"] for s in kc("GET", f"/clients/{c['id']}/default-client-scopes")}
        if "roles" in current:
            print(f"client {name}: has roles")
        else:
            print(f"client {name}: add roles as Default scope")
            if do:
                kc("PUT", f"/clients/{c['id']}/default-client-scopes/{scope['id']}")
    print("done." if do else "\nnothing changed; run with --apply to do this.")


if __name__ == "__main__":
    main()
