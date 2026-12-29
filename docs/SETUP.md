# Setting up a DuckLake catalog with tag-based access control

This guide sets up a DuckLake catalog in PostgreSQL where each user sees only the schemas, tables, views and columns their Keycloak groups, roles or department allow. You control access by putting tags on catalog objects. Tables and views without an `access` tag stay hidden.

Tested with PostgreSQL 18.7 and DuckDB 2.0.1. What was tested with which version: [README.md](README.md).

## How it works

```
Keycloak token ──► pg_oauth_keycloak ──► session variables (groups, roles, department)
                                                │
DuckDB ── ATTACH ducklake:postgres: ──► RLS policies on the ducklake_* tables
                                                │
        visible only with an access tag, and if every controlled tag is granted
```

- A **controlled key** is a tag key with access meaning, such as `access` or `pii`.
- A **grant** gives a principal access to one tag value. The principal is a user, group, role or department.
- A table, view or macro is visible only if it has an `access` tag of its own and **all** controlled tags on it are granted to you. Without an `access` tag it is hidden from every reader.
- The value `public` is granted to everyone: `access = public` releases an object to all readers.
- Schemas and columns need no tag. A tag on them restricts further.
- With nested schemas (DuckLake spec 1.1), the tags of every parent schema count too: a tag on `bronze` hides `bronze.sales` and everything in it.

## Prerequisites

- **pg_oauth_keycloak** is installed and listed in both `oauth_validator_libraries` and `shared_preload_libraries`, with `oauth_keycloak.export_claims = 'department'` (see the main [README](../README.md)).
- **Keycloak sends the right claims:** a *Group Membership* mapper (claim `groups`), a *User Attribute* mapper for `department`, and an *Audience* mapper that adds the PostgreSQL client.

## 1. Database, owner role and pg_hba

```sql
-- as superuser
CREATE ROLE lake_owner LOGIN PASSWORD '…';      -- owns the catalog: installation, upgrades; NOT subject to RLS
CREATE DATABASE lake OWNER lake_owner;
CREATE ROLE etl LOGIN PASSWORD '…';             -- jobs; becomes a member of lake_writer in step 3
```

```
# pg_hba.conf — the lines for owner and jobs must come first
hostssl lake  lake_owner,etl  10.0.1.0/24  scram-sha-256
hostssl lake  all             10.0.0.0/8   oauth issuer="https://kc.example.com/realms/myrealm" scope="openid"
```

## 2. Create the catalog (as owner, from DuckDB)

```sql
INSTALL ducklake; INSTALL postgres;
ATTACH 'ducklake:postgres:host=db.example.com dbname=lake user=lake_owner password=…'
  AS lk (DATA_PATH 's3://bucket/lake/');
CALL lk.set_option('data_inlining_row_limit', 0);   -- keep row data out of the catalog (required)
CREATE SCHEMA lk.sales;  CREATE TABLE lk.sales.orders (id INT, customer VARCHAR, ssn VARCHAR);
```

## 3. Install the RLS layer (as superuser)

```bash
psql -d lake -v catalog_owner=lake_owner -v reader_role=lake_reader -f ducklake_rls.sql
# optional: -v writer_role=lake_writer -v security_role=lake_security   (the defaults)
```

If the catalog holds inlined rows, the script stops and changes nothing. Move them to Parquet first, as owner from DuckDB: `CALL ducklake_flush_inlined_data('lk');`

This script:
- creates the `__security` schema and the roles for readers, writers and security;
- puts a policy on every `ducklake_*` table;
- adds an event trigger that secures catalog tables DuckDB creates later;
- adds triggers that pass tags on to replaced tables, copies and new columns;
- switches data inlining off and refuses inlined rows.

It is safe to re-run, so run it again after upgrading DuckLake. At the end it says how many objects wait for an `access` tag.

**From this moment readers see no table or view that has no `access` tag of its own.** On a catalog that is already in use, do step 6 right after it. This also applies when you upgrade from a version of this script in which untagged objects were visible.

```sql
GRANT lake_writer   TO etl;          -- jobs write data, but can't touch tags or triggers
GRANT lake_security TO sec_admin;    -- the people who decide about tags and grants
```

## 4. Readers

The role name must match the token identity (by default `preferred_username`):

```sql
CREATE ROLE alice LOGIN;
GRANT lake_reader TO alice;
```

## 5. Define keys and grants (as `lake_security` or `lake_owner`)

```sql
INSERT INTO __security.controlled_keys VALUES ('access'), ('pii') ON CONFLICT DO NOTHING;   -- access exists already

INSERT INTO __security.grants (principal_type, principal, tag_key, tag_value) VALUES
  ('department', 'hr',         'access', 'hr'),          -- department claim
  ('group',      '/sales',     'access', 'sales'),       -- Keycloak group (full path)
  ('role',       'pii_reader', 'pii',    'restricted'),  -- Keycloak realm role
  ('user',       'alice',      'access', 'finance');     -- single user
```

## 6. Tag catalog objects (as `lake_security` or `lake_owner`)

Protect columns first, then release the tables. The result is the same the other way round, but the columns would be open in between:

```sql
SELECT __security.tag_column('sales', 'orders', 'ssn', 'pii', 'restricted'); -- column, and every other column called ssn
-- view column (DuckLake spec 1.1): hides the whole view for readers without the grant
SELECT __security.tag_view_column('sales', 'v_customers', 'customer', 'pii', 'restricted');

SELECT __security.tag_object('sales', 'v_orders', 'access', 'sales');        -- release one table, view or macro
SELECT __security.tag_object('sales', 'orders', 'access', 'public');         -- ... to every reader
SELECT __security.tag_all('hr', 'hr');                                       -- release all of hr that has no access tag yet
SELECT __security.tag_object('hr', NULL, 'access', 'hr');                    -- restrict the schema itself
```

The tag on a schema restricts everything in it but releases nothing. With it, a table in `hr` that somebody later releases as `public` by mistake still needs `access = hr`.

Later, in daily work:

```sql
SELECT * FROM __security.waiting();                                -- tables, views, macros and columns nobody has decided on
SELECT __security.accept_columns('sales', 'orders');               -- the waiting columns are harmless
SELECT __security.tag_column('sales', 'x', 'ssn', 'pii', 'public'); -- same name as a protected column, but harmless here
SELECT * FROM __security.tag_log ORDER BY 1 DESC;                  -- who decided what, and what was tagged by name
```

Taking tags back:

```sql
-- removing an access tag hides the object, removing any other tag OPENS what it protected
-- SELECT __security.untag_object('sales', 'v_orders', 'access');
-- SELECT __security.untag_column('sales', 'orders', 'ssn', 'pii');
-- SELECT __security.untag('access', 'sales');                     -- everywhere
```

With nested schemas, the first argument is the dotted schema path. Schema names are only unique under the same parent, so a bare `sales` means the top-level schema `sales` and fails if there is none:

```sql
SELECT __security.tag_object('bronze', NULL, 'layer', 'bronze');                  -- a layer and all its sub-schemas
SELECT __security.tag_object('gold.finance', NULL, 'access', 'finance');          -- one department in one layer
SELECT __security.tag_all('gold.finance', 'finance');                             -- and its tables and views (not sub-schemas)
SELECT __security.tag_column('silver.sales', 'orders', 'ssn', 'pii', 'restricted');
SELECT __security.tag_view_column('gold.finance', 'v_customer_balance', 'iban', 'pii', 'restricted');
```

Tagging is idempotent: the same tag twice gives one row.

A replaced table keeps its tags, and its new columns wait for a decision. A replaced view keeps them only if its SQL is unchanged. All cases: [README.md, Inheritance](README.md#inheritance).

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

`my_principals()` returns no rows in a session that wasn't authenticated through OAuth. Such a session sees only what is released with `access = public`.

## Limits

- **This is catalog-level control.** Parquet files still contain every column. Anyone with read access to `DATA_PATH` can read them directly. To enforce tables, also scope storage credentials per schema or table prefix, or use an encrypted DuckLake. Put truly sensitive columns in their own table and storage prefix.
- **Readers must attach `READ_ONLY`.** Only members of `lake_writer` and `lake_owner` write.
- **Protected values in an open column are not noticed**, for example `INSERT ... SELECT ssn` into a column `note`. See limit 5 in the README.
- **The owner, superusers and BYPASSRLS roles see everything.**

See [README.md](README.md) for the full rule set and [test_ducklake_rls.sh](test_ducklake_rls.sh) for an end-to-end test.
