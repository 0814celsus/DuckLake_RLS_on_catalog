# Setting up a DuckLake catalog with tag-based access control

This guide sets up a DuckLake catalog in PostgreSQL where each user sees only the schemas, tables, views and columns their Keycloak groups, roles or department allow. You control access by putting tags on catalog objects.

Tested with PostgreSQL 18.7 / 19.0, DuckDB 1.5.6 and pg_oauth_keycloak.

## How it works

```
Keycloak token ──► pg_oauth_keycloak ──► session variables (groups, roles, department)
                                                │
DuckDB ── ATTACH ducklake:postgres: ──► RLS policies on the ducklake_* tables
                                                │
                     visible only if every controlled tag is granted
```

- A **controlled key** is a tag key with access meaning, such as `access` or `pii`.
- A **grant** gives a principal access to one tag value. The principal is a user, group, role or department.
- A schema, table, view or column carrying controlled tags is visible only if **all** of those tags are granted to you. Untagged objects are visible to everyone.
- With nested schemas (DuckLake spec 1.1), the tags of every parent schema count too: a tag on `bronze` hides `bronze.sales` and everything in it.

## Prerequisites

- **pg_oauth_keycloak** is installed and listed in both `oauth_validator_libraries` and `shared_preload_libraries`, with `oauth_keycloak.export_claims = 'department'` (see the main [README](../README.md)).
- **Keycloak sends the right claims:** a *Group Membership* mapper (claim `groups`), a *User Attribute* mapper for `department`, and an *Audience* mapper that adds the PostgreSQL client.

## 1. Database, owner role and pg_hba

```sql
-- as superuser
CREATE ROLE lake_owner LOGIN PASSWORD '…';      -- DuckDB writers / admins; NOT subject to RLS
CREATE DATABASE lake OWNER lake_owner;
```

```
# pg_hba.conf — the owner line must come first
hostssl lake  lake_owner  10.0.1.0/24  scram-sha-256
hostssl lake  all         10.0.0.0/8   oauth issuer="https://kc.example.com/realms/myrealm" scope="openid"
```

## 2. Create the catalog (as owner, from DuckDB)

```sql
INSTALL ducklake; INSTALL postgres;
ATTACH 'ducklake:postgres:host=db.example.com dbname=lake user=lake_owner password=…'
  AS lk (DATA_PATH 's3://bucket/lake/');
CALL lk.set_option('data_inlining_row_limit', 0);   -- keep row data out of the catalog (recommended)
CREATE SCHEMA lk.sales;  CREATE TABLE lk.sales.orders (id INT, customer VARCHAR, ssn VARCHAR);
```

## 3. Install the RLS layer (as superuser)

```bash
psql -d lake -v catalog_owner=lake_owner -v reader_role=lake_reader -f ducklake_rls.sql
```

This script:
- creates the `__security` schema;
- puts a policy on every `ducklake_*` table;
- adds an event trigger that secures catalog tables DuckDB creates later.

It is safe to re-run, so run it again after upgrading DuckLake.

## 4. Readers

The role name must match the token identity (by default `preferred_username`):

```sql
CREATE ROLE alice LOGIN;
GRANT lake_reader TO alice;
```

## 5. Define keys and grants (as `lake_owner`)

```sql
INSERT INTO __security.controlled_keys VALUES ('access'), ('pii');

INSERT INTO __security.grants (principal_type, principal, tag_key, tag_value) VALUES
  ('department', 'hr',         'access', 'hr'),          -- department claim
  ('group',      '/sales',     'access', 'sales'),       -- Keycloak group (full path)
  ('role',       'pii_reader', 'pii',    'restricted'),  -- Keycloak realm role
  ('user',       'alice',      'access', 'finance');     -- single user
```

## 6. Tag catalog objects (as `lake_owner`)

```sql
SELECT __security.tag_object('hr', NULL, 'access', 'hr');                    -- whole schema
SELECT __security.tag_object('sales', 'v_orders', 'access', 'sales');        -- table or view
SELECT __security.tag_column('sales', 'orders', 'ssn', 'pii', 'restricted'); -- column
-- view column (DuckLake spec 1.1): hides the whole view for readers without the grant
SELECT __security.tag_view_column('sales', 'v_customers', 'customer', 'pii', 'restricted');
SELECT __security.untag('access', 'sales');                                   -- remove a tag everywhere
```

With nested schemas, the first argument is the dotted schema path. Schema names are only unique under the same parent, so a bare `sales` means the top-level schema `sales` and fails if there is none:

```sql
SELECT __security.tag_object('bronze', NULL, 'layer', 'bronze');                  -- a layer and all its sub-schemas
SELECT __security.tag_object('gold.finance', NULL, 'access', 'finance');          -- one department in one layer
SELECT __security.tag_column('silver.sales', 'orders', 'ssn', 'pii', 'restricted');
SELECT __security.tag_view_column('gold.finance', 'v_customer_balance', 'iban', 'pii', 'restricted');
```

Tagging is idempotent: the same tag twice gives one row.

Re-tag after `CREATE OR REPLACE TABLE` or `CREATE OR REPLACE VIEW`: the replacement gets a new id, and its table, view and column tags don't carry over. Tags on its schemas still apply, so classify at schema level where you can.

Use these helper functions instead of DuckDB's own tagging. DuckDB 1.5.6 refuses to attach a catalog that contains column tags other than `comment`. The helpers hide controlled tags from every DuckDB session, the owner's included.

## 7. Connect as a reader (DuckDB)

```bash
export PGOAUTHTOKEN="<access token from Keycloak>"
```

```sql
ATTACH 'ducklake:postgres:host=db.example.com dbname=lake user=alice
        oauth_issuer=https://kc.example.com/realms/myrealm oauth_client_id=my-app'
  AS lk (READ_ONLY, DATA_PATH 's3://bucket/lake/');
SELECT schema_name, table_name FROM duckdb_tables() WHERE database_name = 'lk';
-- with nested schemas schema_name is only the last component; duckdb_schemas() has parent_schema
```

Use `PGOAUTHTOKEN`: with DuckDB 1.5.6, `SET pg_oauth_token` is not passed to the connection DuckLake opens to the catalog.

## 8. Verify

From a reader session (psql, or DuckDB's `postgres_query`):

```sql
SELECT * FROM __security.my_principals();     -- what the policies see for you
SELECT column_name FROM ducklake_column WHERE end_snapshot IS NULL;
```

`my_principals()` returns no rows in a session that wasn't authenticated through OAuth. Such a session sees untagged objects only.

## Limits

- **This is catalog-level control.** Parquet files still contain every column. Anyone with read access to `DATA_PATH` can read them directly. To enforce tables, also scope storage credentials per schema or table prefix, or use an encrypted DuckLake. Put truly sensitive columns in their own table and storage prefix.
- **Readers must attach `READ_ONLY`.** Only `lake_owner` writes.
- **The owner, superusers and BYPASSRLS roles see everything.**

See [README.md](README.md) for the full rule set and [test_ducklake_rls.sh](test_ducklake_rls.sh) for an end-to-end test.
