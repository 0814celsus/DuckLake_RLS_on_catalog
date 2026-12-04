# DuckLake RLS test app (miniHost project `ducklake-rls`)

Opens the DuckLake catalog **as the person viewing the app**, with their own
Keycloak access token, and shows what the catalog's row-level security lets
them see: the token's claims, the PostgreSQL session (`system_user` is
`oauth:<user>`), the RLS principals, and every visible table and view with
its columns and row count.

```
browser ─► miniHost (Keycloak login) ─► X-Platform-Access-Token
        ─► app.R: SET GLOBAL pg_oauth_token, ATTACH 'ducklake:postgres:… user=<viewer> oauth_issuer=…'
        ─► PostgreSQL db-01: OAUTHBEARER ─► pg_oauth_keycloak ─► RLS on the ducklake_* tables
```

URL: https://minihost.strigo.lab/apps/ducklake-rls/

## What it needs

| Where | What |
|---|---|
| miniHost `.env` | `PLATFORM_FORWARD_ACCESS_TOKENS=true` |
| `platform.toml` | `[app] forward_access_token = true`, connection settings in `[env]` |
| Keycloak, client `platform` | access tokens with `aud` = `postgres-validator` **only**, `groups` (full path) and `department`. The validator rejects a token with several audiences unless `azp` is `postgres-validator`, so the default scope `roles` (which adds `account`) is replaced by a User Realm Role mapper on `platform-dedicated` |
| PostgreSQL | the viewer's login role (ldap2pg) in `ducklake_user`; `pg_hba` line `hostssl … +ducklake_user … oauth` |
| project secrets | `S3_ACCESS_KEY`, `S3_SECRET_KEY` (MinIO, for reading the Parquet files) |
| `/data/duckdb-ext` | the self-built v2.0.1 extensions (below) |
| `renv.lock` | duckdb 2.0.1 + DBI from PPM `noble/latest` (the base image's own CRAN snapshot is older) |

### Extensions

db-02 has no AVX2, so DuckDB's official extension builds crash with SIGILL.
The app loads the self-built ones from the project's `/data/duckdb-ext` and
never downloads (`autoinstall_known_extensions = false`). Install them there
once, and again after rebuilding them, with the project's own image:

```sh
IMG=$(docker inspect -f '{{.Config.Image}}' platform-app-ducklake-rls 2>/dev/null || \
      docker images --format '{{.Repository}}:{{.Tag}}' platform/ducklake-rls | head -1)
docker run --rm --user 10001 \
  -v /home/christoph/src/duckdb-v2.0.1/build/release/repository:/repo:ro \
  -v /var/lib/platform/data/ducklake-rls:/data "$IMG" Rscript -e '
    con <- DBI::dbConnect(duckdb::duckdb(config = list(allow_unsigned_extensions = "true",
             extension_directory = "/data/duckdb-ext")))
    for (e in c("ducklake", "postgres_scanner", "httpfs", "json", "icu"))
      DBI::dbExecute(con, sprintf("FORCE INSTALL %s FROM %s", e, "\x27/repo\x27"))'
```

## End-to-end test

`tools/e2e_minihost.py` logs in to miniHost through Keycloak as each user in
`.env` (`user=password` lines, git-ignored), opens the app over Shiny's
websocket, and prints what that user sees:

```sh
uv run tools/e2e_minihost.py            # all users
uv run tools/e2e_minihost.py alice --json
```

## Notes

- Shiny reads the headers once, when the session opens; the app runs its
  checks right then, while the token is fresh. Reload the page for a new token.
- Every Shiny session gets its own DuckDB instance, and the token is set per
  instance (`SET GLOBAL pg_oauth_token`), not in the process-wide
  `PGOAUTHTOKEN`, so concurrent viewers can't mix tokens.
- The raw token is never shown, only its decoded claims.
- The S3 credentials are the same for every viewer: the RLS protects the
  catalog, not the Parquet files (see `docs/README.md`, "Limits").
