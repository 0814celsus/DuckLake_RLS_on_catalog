# Tag-driven RLS for a DuckLake catalog

`ducklake_rls.sql` adds row-level security (RLS) to a DuckLake catalog stored in PostgreSQL. A user then sees only the schemas, tables, views, macros and columns their Keycloak groups, roles or department allow. **What nobody has released stays hidden.** These values come from the token, are set by `pg_oauth_keycloak`, and cannot be changed by the user.

Step-by-step setup: [SETUP.md](SETUP.md). How the policies work, with diagrams: [rls_explained.qmd](rls_explained.qmd).

It was tested with PostgreSQL 18.7 and 19.0 and DuckDB 1.5.6 (DuckLake spec 1.0). The spec-1.1 parts (view-column tags, nested schemas) have so far only been tested for their policy logic, without OAuth: PostgreSQL 17.12 with a stubbed `my_principals()`, and DuckDB 2.0.1 built without AVX2 ([test_rls_local.R](test_rls_local.R)). On 2026-12-04 it was tested end to end on PostgreSQL 18.7 with `pg_oauth_keycloak` and real Keycloak tokens: users log in to miniHost, whose app `ducklake-rls` attaches the lake with their token through DuckDB 2.0.1 (see `ducklake_rls.qmd`, step 8).

Those runs were made with the previous version, in which untagged objects were visible. The current version (own `access` tag, inheritance, writer and security roles, no inlining) was tested on PostgreSQL 18.7 with `pg_oauth_keycloak`, a mock identity provider and DuckDB 2.0.0. [test_ducklake_rls.sh](test_ducklake_rls.sh) ran through there. After that the release rules were tightened (see [Inheritance](#inheritance)). With them, [test_rls_local.R](test_rls_local.R) passes all 39 checks and [test_rls_release.R](test_rls_release.R) all 42, on PostgreSQL 18.7 with DuckDB 2.0.1, without OAuth. A short check on a spec-1.0 catalog (DuckDB 1.5.5) also worked. Not repeated yet: any test with OAuth, PostgreSQL 19.

## Setup

```sql
-- as superuser, in the catalog database
\i ducklake_rls.sql      -- psql -v catalog_owner=lake_owner -v reader_role=lake_reader
                         --      [-v writer_role=lake_writer -v security_role=lake_security]
GRANT lake_reader   TO alice, bob;
GRANT lake_writer   TO etl;           -- jobs: write data, decide nothing
GRANT lake_security TO sec_admin;     -- tags and grants

-- as lake_security or the catalog owner
INSERT INTO __security.controlled_keys VALUES ('access'), ('pii') ON CONFLICT DO NOTHING;
INSERT INTO __security.grants VALUES
  ('department', 'hr',         'access', 'hr'),
  ('group',      '/sales',     'access', 'sales'),
  ('role',       'pii_reader', 'pii',    'restricted');
-- protect columns, release tables and views (the order makes no difference to the result)
SELECT __security.tag_column('sales', 'orders', 'ssn', 'pii', 'restricted');
SELECT __security.tag_view_column('sales', 'v_customers', 'customer', 'pii', 'restricted');  -- spec 1.1
SELECT __security.tag_object('sales', 'v_orders', 'access', 'sales');     -- one table, view or macro
SELECT __security.tag_object('sales', 'orders', 'access', 'public');      -- every reader
SELECT __security.tag_all('hr', 'hr');                                    -- everything in hr that has no access tag yet
SELECT __security.tag_object('hr', NULL, 'access', 'hr');                 -- the schema: restricts all of it, releases nothing
SELECT * FROM __security.waiting();                                       -- what is still hidden, and why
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

- A table, view or macro is visible only if it has an `access` tag **of its own** and every controlled tag on it is covered by a grant to one of the session's principals. Without an `access` tag it is hidden from readers. A tag on the schema doesn't replace it.
- Schemas and columns need no tag. A tag on them only restricts: columns are open unless tagged.
- The value `public` is granted to every reader (`access = public`). `public` and other values of the same key replace each other. Several other values of one key mean AND.
- **A release covers what `waiting()` shows, nothing else.** What is added later waits. Columns that were dropped before the release stay hidden in time travel.
- `review` is a built-in key for columns that wait for a decision. It can't be granted. `accept_columns()` or any `tag_column()` ends it, table by table.
- Tags count across all snapshots. Time travel to a snapshot from before a tag was added does not get around it.
- Principals exist only when `system_user LIKE 'oauth:%'`.
- Every DuckLake catalog table gets a policy. `ducklake_snapshot_changes` is hidden from readers, because it names every table ever created. Readers get no access at all to catalog tables the script doesn't know (for example, ones a future DuckLake version adds), until someone reviews them. The script prints a warning.
- **Partition values of a hidden column are hidden**, file by file (`ducklake_file_partition_value`). Values of visible columns stay readable: DuckLake looks up `bucket()` values there to skip files, and a missing value would silently drop rows from the result. Two things remain visible for a table partitioned by a hidden column: which rows share a file, and so the same value, and the file paths. Paths contain the values (`iban=.../`) unless the catalog is `ENCRYPTED` or the option `hive_file_pattern` is `false`. DuckDB 2.0.1 ignores both when it merges or rewrites files, `CHECKPOINT` included (fixed on DuckLake `main`, PR 1974). So it is best not to partition by a protected column.
- **Data inlining is not allowed.** Inlined rows would sit unencrypted in PostgreSQL, and a hidden column would hide whole rows. The script sets `data_inlining_row_limit = 0` for the catalog, and a trigger refuses inlined rows, also from the owner and also if somebody raises the limit again. If the catalog already holds inlined rows, the script stops: run `CALL ducklake_flush_inlined_data('<catalog>')` first.
- Classification tags are hidden from every DuckDB session, including the owner's, using `FORCE ROW LEVEL SECURITY`. DuckDB 1.5.6 refuses to attach a catalog that contains column tags other than `comment`. DuckDB 2.0.1 accepts them, but hiding them keeps classification under the control of the helper functions.
- View columns (DuckLake spec 1.1, `ducklake_view_column_tag`) follow the same pattern as table columns. Views have no column rows in the catalog: DuckDB derives a view's columns from its SQL. So an ungranted controlled tag on a view column hides the **whole view**. On a spec-1.0 catalog the view-column parts are inactive. Re-run the script after upgrading.
- A view that uses a hidden table column fails to bind for that user, so it fails closed.
- A table whose columns are all hidden from a reader is hidden as a whole. DuckLake would otherwise refuse to load the complete catalog for that reader.
- Nested schemas (spec 1.1): an object is visible only if the tags of its schema **and every parent schema** are granted. The helpers take a dotted schema path (`gold.finance`), because names are only unique under the same parent.

## Inheritance

Triggers in PostgreSQL run when DuckLake commits, so they work for every client:

| What happens | Result |
|---|---|
| New table, view or macro | No `access` tag: hidden until somebody decides |
| `CREATE OR REPLACE TABLE`, or drop/rename and create under the same name (dbt) | Keeps its tags. Columns that weren't there before wait (`review`) |
| ... but a protected column is gone (renamed, for example) | No `access` tag: the whole table waits |
| `ALTER TABLE ... ADD COLUMN` on a released table | The new column waits, the rest stays visible |
| A new field inside a `STRUCT` column, also by a replace | The whole column waits |
| A column is protected with `tag_column()` | Every column with this name gets the same tag, in new and existing tables, released or not (`ssn` in a copy stays `pii = restricted`) |
| ... and the name is a field inside a `STRUCT` | The whole `STRUCT` column gets the tag |
| ... and the text of a view contains the name | The whole view gets the tag |
| A view is replaced | Keeps its tags only if the SQL text is identical, otherwise it waits |
| A macro is replaced | It waits |
| `RENAME` of a table, view or column | Keeps its tags (same id) |

Is a name match wrong? Decide it for that column or view: `tag_column('sales', 'x', 'ssn', 'pii', 'public')`. Your own decision always replaces a tag that was set by name, and later name matches don't touch it. `untag_column()` is not a decision: the tag comes back with the next match. If a name is protected with several values, a match gets all of them.

Protecting a common name such as `id` or `name` therefore hides it everywhere. Everything is logged in `__security.tag_log`, tags set by name with the action `by name`.

## Roles

| Role | Can | Can't |
|---|---|---|
| `lake_reader` | Read what the tags allow | Write, see tags or grants |
| `lake_writer` | Write data, create and replace tables and views | Set, see or remove controlled tags; change the triggers |
| `lake_security` | Set tags and grants, see `waiting()` and `tag_log` | Write data |
| catalog owner | All of this | Write controlled tags directly, past the helpers |

Run ETL jobs as members of `lake_writer`. A job that runs as catalog owner owns the tables, and could switch the triggers off.

## Limits

1. **Table-level security in the catalog is not data security.** Parquet files hold every column. Anyone with read access to `DATA_PATH` can run `read_parquet()` on them, and the file paths of visible tables are visible (see `test_ducklake_rls.sh`, section 4). To really enforce table-level access, also do one of these:
   - Scope storage credentials per table or schema prefix.
   - Use an `ENCRYPTED` DuckLake. The per-file keys are stored in `ducklake_data_file.encryption_key`, which this RLS already filters.
2. **Column hiding only works against well-behaved DuckDB clients.** A user who can read a table's files, or holds their keys, gets every column. Put truly sensitive columns in a separate table with its own storage prefix and credentials.
3. **Readers must be read-only.** Writers must be roles that see the whole catalog (`lake_writer` or the owner). A writer with a filtered view could allocate conflicting IDs or overwrite metadata it can't see.
4. **The catalog owner, superusers and BYPASSRLS roles bypass RLS.** The hardened validator refuses OAuth logins to SUPERUSER and BYPASSRLS roles by default.
5. **Values written into a column that is already open are not noticed.** `INSERT INTO sales.orders (note) SELECT ssn ...` puts protected values under the name of a released column. The same is true for `CREATE OR REPLACE TABLE` if the column keeps its name. The catalog sees names and types, not where values come from. Only people and jobs that may read protected columns can do this. So restrict who that is, and review their jobs.
