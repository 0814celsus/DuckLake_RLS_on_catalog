# Tag-driven RLS for a DuckLake catalog

`ducklake_rls.sql` adds row-level security (RLS) to a DuckLake catalog stored in PostgreSQL. A user then sees only the schemas, tables, views and columns their Keycloak groups, roles or department allow. These values come from the token, are set by `pg_oauth_keycloak`, and cannot be changed by the user.

Step-by-step setup: [SETUP.md](SETUP.md). How the policies work, with diagrams: [rls_explained.qmd](rls_explained.qmd).

It was tested with PostgreSQL 18.7 and 19.0 and DuckDB 1.5.6 (DuckLake spec 1.0). The spec-1.1 parts (view-column tags, nested schemas) have so far only been tested for their policy logic, without OAuth: PostgreSQL 17.12 with a stubbed `my_principals()`, and DuckDB 2.0.1 built without AVX2 ([test_rls_local.R](test_rls_local.R), 27 of 28 checks, the failing one is limit 5). On 2026-12-04 it was tested end to end on PostgreSQL 18.7 with `pg_oauth_keycloak` and real Keycloak tokens: users log in to miniHost, whose app `ducklake-rls` attaches the lake with their token through DuckDB 2.0.1 (see `ducklake_rls.qmd`, step 8).

## Setup

```sql
-- as superuser, in the catalog database
\i ducklake_rls.sql      -- psql -v catalog_owner=lake_owner -v reader_role=lake_reader
GRANT lake_reader TO alice, bob;

-- as the catalog owner
INSERT INTO __security.controlled_keys VALUES ('access'), ('pii');
INSERT INTO __security.grants VALUES
  ('department', 'hr',         'access', 'hr'),
  ('group',      '/sales',     'access', 'sales'),
  ('role',       'pii_reader', 'pii',    'restricted');
SELECT __security.tag_object('hr', NULL, 'access', 'hr');                 -- whole schema
SELECT __security.tag_object('sales', 'v_orders', 'access', 'sales');     -- table or view
SELECT __security.tag_column('sales', 'orders', 'ssn', 'pii', 'restricted');
SELECT __security.tag_view_column('sales', 'v_customers', 'customer', 'pii', 'restricted');  -- spec 1.1
-- nested schemas (spec 1.1): dotted path, e.g. a medallion layout
SELECT __security.tag_object('gold.finance', NULL, 'access', 'finance');
```

Readers connect from DuckDB like this:

```sql
-- the token goes in the environment: PGOAUTHTOKEN=<access token>
-- (SET pg_oauth_token is not passed to the DuckLake metadata connection in 1.5.6;
--  in 2.0.1 SET GLOBAL pg_oauth_token = '<token>' works, per DuckDB instance)
ATTACH 'ducklake:postgres:host=db port=5432 dbname=lake user=alice
        oauth_issuer=https://kc.example.com/realms/x oauth_client_id=pg-validator'
  AS lk (READ_ONLY, DATA_PATH 's3://bucket/lake/');
```

## Rules

- An object or column is visible only if every controlled tag on it is covered by a grant to one of the session's principals. Untagged objects are visible.
- Tags count across all snapshots. Time travel to a snapshot from before a tag was added does not get around it.
- Principals exist only when `system_user LIKE 'oauth:%'`.
- Every DuckLake catalog table gets a policy. `ducklake_snapshot_changes` is hidden from readers, because it names every table ever created. Catalog tables the script doesn't know (for example, ones a future DuckLake version adds) are denied until someone reviews them.
- Inlined row data (`ducklake_inlined_data_*`) is visible only when the reader can see **every** column of that table. An event trigger secures these tables as soon as DuckDB creates them.
- Classification tags are hidden from every DuckDB session, including the owner's, using `FORCE ROW LEVEL SECURITY`. DuckDB 1.5.6 refuses to attach a catalog that contains column tags other than `comment`. DuckDB 2.0.1 accepts them, but hiding them keeps classification under the control of the helper functions.
- View columns (DuckLake spec 1.1, `ducklake_view_column_tag`) follow the same pattern as table columns. Views have no column rows in the catalog: DuckDB derives a view's columns from its SQL. So an ungranted controlled tag on a view column hides the **whole view**. On a spec-1.0 catalog the view-column parts are inactive. Re-run the script after upgrading.
- A view that uses a hidden table column fails to bind for that user, so it fails closed.
- Nested schemas (spec 1.1): an object is visible only if the tags of its schema **and every parent schema** are granted. The helpers take a dotted schema path (`gold.finance`), because names are only unique under the same parent.

## Limits

1. **Table-level security in the catalog is not data security.** Parquet files hold every column. Anyone with read access to `DATA_PATH` can run `read_parquet()` on them, and the file paths of visible tables are visible (see `test_ducklake_rls.sh`, section 4). To really enforce table-level access, also do one of these:
   - Scope storage credentials per table or schema prefix.
   - Use an `ENCRYPTED` DuckLake. The per-file keys are stored in `ducklake_data_file.encryption_key`, which this RLS already filters.
2. **Column hiding only works against well-behaved DuckDB clients.** A user who can read a table's files, or holds their keys, gets every column. Put truly sensitive columns in a separate table with its own storage prefix and credentials.
3. **Readers must be read-only.** Writers must be roles that see the whole catalog. A writer with a filtered view could allocate conflicting IDs or overwrite metadata it can't see.
4. **The catalog owner, superusers and BYPASSRLS roles bypass RLS.** The hardened validator refuses OAuth logins to SUPERUSER and BYPASSRLS roles by default.
5. **`CREATE OR REPLACE` drops the classification.** Replacing a table or view gives it a new `table_id` or `view_id`, and tags point at ids, so the replacement is unclassified and visible to everyone. Schema tags, including those of parent schemas, still apply. Re-tag after every replace, and classify at schema level where possible. `RENAME` keeps the id and is not affected.
