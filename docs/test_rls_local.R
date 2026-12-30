# Test of docs/ducklake_rls.sql: POLICY LOGIC ONLY, WITHOUT OAUTH.
#
# Runs the real script against a THROWAWAY PostgreSQL (PostgreSQL 17: PG 17 has
# no OAuth). It DROPS the database "lake" and creates roles, so it only talks
# to 127.0.0.1:55432 with trust auth. __security.my_principals() is replaced by
# a test stub that reads principals from a per-role setting; everything
# downstream of it is the real script. The end-to-end test with real Keycloak
# tokens on PostgreSQL 18 is a separate step (ducklake_rls.qmd).
#
#   initdb -D /tmp/pgtest -U postgres --auth=trust
#   pg_ctl -D /tmp/pgtest -o "-p 55432 -c listen_addresses=127.0.0.1" start
#   Rscript docs/test_rls_local.R docs/ducklake_rls.sql /tmp/lakedata
#
# Catalog: medallion layers as nested schemas (DuckLake spec 1.1)
#   lake.main.regions                       access=public, reference data
#   lake.bronze.{sales,finance}.*_raw       layer=bronze  + access=<dept>
#   lake.silver.{sales,finance}.*           layer=silver  + access=<dept>
#   lake.gold.{sales,finance}.*             access=<dept>
# access is set twice: on the department schema (restricts everything in it) and,
# with tag_all(), on every table and view (without it they stay hidden).
suppressMessages(library(DBI))
args    <- commandArgs(TRUE)
script  <- args[1]
datadir <- args[2]
repo    <- "/home/christoph/src/duckdb-v2.0.1/build/release/repository"
PORT    <- 55432

psql <- function(sql = NULL, user = "postgres", db = "lake", file = NULL, vars = character()) {
  a <- c("-X", "-q", "-h", "127.0.0.1", "-p", PORT, "-U", user, "-d", db, "-v", "ON_ERROR_STOP=1",
         unlist(lapply(vars, function(v) c("-v", v))))
  a <- if (is.null(file)) c(a, "-c", shQuote(sql)) else c(a, "-f", file)
  out <- suppressWarnings(system2("psql", a, stdout = TRUE, stderr = TRUE))
  st  <- attr(out, "status")
  if (!is.null(st) && st != 0) stop("psql failed:\n", paste(out, collapse = "\n"))
  invisible(out)
}
pgq <- function(sql, user = "postgres") {
  con <- dbConnect(RPostgres::Postgres(), host = "127.0.0.1", port = PORT, user = user, dbname = "lake",
                   bigint = "integer")
  on.exit(dbDisconnect(con))
  dbGetQuery(con, sql)
}
duck_session <- function(user, read_only = TRUE) {
  d <- dbConnect(duckdb::duckdb(config = list(allow_unsigned_extensions = "true")))
  for (e in c("ducklake", "postgres_scanner")) {
    dbExecute(d, sprintf("INSTALL %s FROM '%s'", e, repo)); dbExecute(d, sprintf("LOAD %s", e))
  }
  dbExecute(d, sprintf("ATTACH 'ducklake:postgres:host=127.0.0.1 port=%d dbname=lake user=%s' AS lake (%s)",
                       PORT, user, if (read_only) "READ_ONLY" else sprintf("DATA_PATH '%s'", datadir)))
  d
}
# full object paths, e.g. "gold.finance.v_customer_balance (view)"
visible <- function(d) {
  objs <- dbGetQuery(d, "
    WITH s AS (SELECT oid, coalesce(parent_schema || '.', '') || schema_name AS path
               FROM duckdb_schemas() WHERE database_name = 'lake')
    SELECT s.path || '.' || t.table_name AS o FROM duckdb_tables() t JOIN s ON s.oid = t.schema_oid
    WHERE t.database_name = 'lake'
    UNION ALL
    SELECT s.path || '.' || v.view_name || ' (view)' FROM duckdb_views() v JOIN s ON s.oid = v.schema_oid
    WHERE v.database_name = 'lake' AND NOT v.internal
    ORDER BY 1")$o
  schemas <- dbGetQuery(d, "SELECT coalesce(parent_schema || '.', '') || schema_name AS p FROM duckdb_schemas()
                            WHERE database_name = 'lake' ORDER BY 1")$p
  cols <- function(schema, tbl) dbGetQuery(d, sprintf("
    SELECT c.column_name FROM duckdb_columns() c JOIN duckdb_schemas() s ON s.oid = c.schema_oid
    WHERE c.database_name = 'lake' AND coalesce(s.parent_schema || '.', '') || s.schema_name = '%s'
      AND c.table_name = '%s' ORDER BY c.column_index", schema, tbl))$column_name
  list(objects = objs, schemas = schemas, cols = cols)
}
results <- c()
check <- function(label, got, want) {
  ok <- setequal(got, want)
  cat(sprintf("  [%s] %s\n", if (ok) "PASS" else "FAIL", label))
  if (!ok) cat("     got:  ", paste(got, collapse = ", "), "\n     want: ", paste(want, collapse = ", "), "\n")
  results <<- c(results, ok)
}
refused <- function(expr) tryCatch({force(expr); "ran"}, error = function(e) "refused")

cat("== 0. fresh database, roles\n")
psql("DROP DATABASE IF EXISTS lake", db = "postgres")
for (r in c("dl_admin LOGIN", "ducklake_user NOLOGIN", "alice LOGIN", "bob LOGIN", "carol LOGIN", "dave LOGIN"))
  psql(sprintf("DO $$BEGIN CREATE ROLE %s; EXCEPTION WHEN duplicate_object THEN NULL; END$$", r), db = "postgres")
psql("GRANT ducklake_user TO alice, bob, carol, dave", db = "postgres")
psql("CREATE DATABASE lake OWNER dl_admin", db = "postgres")
unlink(datadir, recursive = TRUE); dir.create(datadir)

cat("== 1. owner creates the medallion catalog (DuckDB 2.0.1, nested schemas)\n")
d <- duck_session("dl_admin", read_only = FALSE)
for (s in c(
  "CALL lake.set_option('data_inlining_row_limit', 0)",
  "CREATE TABLE lake.main.regions (code VARCHAR, name VARCHAR)",
  "INSERT INTO lake.main.regions VALUES ('EU', 'Europe'), ('US', 'United States')",
  "CREATE SCHEMA lake.bronze", "CREATE SCHEMA lake.silver", "CREATE SCHEMA lake.gold",
  "CREATE SCHEMA lake.bronze.sales", "CREATE SCHEMA lake.bronze.finance",
  "CREATE SCHEMA lake.silver.sales", "CREATE SCHEMA lake.silver.finance",
  "CREATE SCHEMA lake.gold.sales",   "CREATE SCHEMA lake.gold.finance",
  "CREATE TABLE lake.bronze.sales.orders_raw AS SELECT 1 AS id, 'acme' AS customer, 120.0 AS amount, '123-45-6789' AS ssn, 'EU' AS region",
  "CREATE TABLE lake.bronze.finance.invoices_raw AS SELECT 1 AS invoice_id, 'acme' AS customer, 120.0 AS amount, 'AT611904300234573201' AS iban",
  "CREATE TABLE lake.silver.sales.orders AS SELECT id, customer, amount, ssn, region FROM lake.bronze.sales.orders_raw",
  "CREATE TABLE lake.silver.finance.invoices AS SELECT * FROM lake.bronze.finance.invoices_raw",
  "CREATE TABLE lake.gold.sales.revenue_by_region AS SELECT region, sum(amount) AS revenue FROM lake.silver.sales.orders GROUP BY ALL",
  "CREATE VIEW lake.gold.sales.v_top_regions AS SELECT region, revenue FROM revenue_by_region ORDER BY revenue DESC",
  "CREATE TABLE lake.gold.finance.balances AS SELECT customer, sum(amount) AS balance, any_value(iban) AS iban FROM lake.silver.finance.invoices GROUP BY ALL",
  "CREATE VIEW lake.gold.finance.v_customer_balance AS SELECT customer, balance, iban FROM balances",
  "COMMENT ON COLUMN lake.gold.finance.v_customer_balance.balance IS 'open balance in EUR'"
)) dbExecute(d, s)
dbDisconnect(d, shutdown = TRUE)
print(pgq("SELECT schema_id, schema_name, parent_schema_id FROM ducklake_schema WHERE end_snapshot IS NULL ORDER BY 1"))

cat("== 2. install RLS (twice: must be idempotent)\n")
for (i in 1:2) psql(file = script, vars = c("catalog_owner=dl_admin", "reader_role=ducklake_user"))

cat("== 3. TEST STUB for OAuth principals (throwaway DB only)\n")
psql("CREATE OR REPLACE FUNCTION __security.my_principals() RETURNS TABLE (ptype text, pname text)
      LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
        SELECT 'user'::text, session_user::text
        UNION ALL
        SELECT x->>0, x->>1 FROM jsonb_array_elements(
          coalesce(nullif(current_setting('test.principals', true), ''), '[]')::jsonb) x
      $$")
principals <- list(
  alice = '[["department","sales"],["group","/analysts"]]',          # sales analyst
  bob   = '[["department","finance"]]',                              # finance, gold only
  carol = '[]',                                                      # nobody
  dave  = '[["group","/data-engineering"],["role","pii_reader"]]')   # engineer with PII access
for (u in names(principals))
  psql(sprintf("ALTER ROLE %s IN DATABASE lake SET test.principals = '%s'", u, principals[[u]]))

cat("== 4a. nothing has an access tag yet\n")
d <- duck_session("dave"); v <- visible(d); dbDisconnect(d, shutdown = TRUE)
check("nobody sees a table or view before the classification", length(v$objects), 0)
check("waiting() lists all 9 tables and views", pgq("SELECT count(*) AS n FROM __security.waiting()", "dl_admin")$n, 9)

cat("== 4b. classification as dl_admin (schema paths)\n")
psql(user = "dl_admin", "
  INSERT INTO __security.controlled_keys VALUES ('layer'), ('access'), ('pii') ON CONFLICT DO NOTHING;
  INSERT INTO __security.grants VALUES
    ('group',      '/data-engineering', 'layer',  'bronze'),
    ('group',      '/data-engineering', 'layer',  'silver'),
    ('group',      '/analysts',         'layer',  'silver'),
    ('group',      '/data-engineering', 'access', 'sales'),
    ('group',      '/data-engineering', 'access', 'finance'),
    ('department', 'sales',             'access', 'sales'),
    ('department', 'finance',           'access', 'finance'),
    ('role',       'pii_reader',        'pii',    'restricted');
  SELECT __security.tag_object('bronze', NULL, 'layer', 'bronze');
  SELECT __security.tag_object('silver', NULL, 'layer', 'silver');
  SELECT __security.tag_object(l || '.' || dept, NULL, 'access', dept)
    FROM unnest(ARRAY['bronze','silver','gold']) l, unnest(ARRAY['sales','finance']) dept;
  SELECT __security.tag_all('main', 'public');
  SELECT __security.tag_all(l || '.' || dept, dept)
    FROM unnest(ARRAY['bronze','silver','gold']) l, unnest(ARRAY['sales','finance']) dept;
  SELECT __security.tag_column('bronze.sales', 'orders_raw', 'ssn', 'pii', 'restricted');
  SELECT __security.tag_column('silver.sales', 'orders', 'ssn', 'pii', 'restricted');
  SELECT __security.tag_column('gold.finance', 'balances', 'iban', 'pii', 'restricted');
  SELECT __security.tag_view_column('gold.finance', 'v_customer_balance', 'iban', 'pii', 'restricted');")
check("tag_object('gold.sales') tagged gold.sales, not bronze.sales or silver.sales",
  pgq("SELECT p.schema_name || '.' || s.schema_name AS path FROM ducklake_tag t
       JOIN ducklake_schema s ON s.schema_id = t.object_id JOIN ducklake_schema p ON p.schema_id = s.parent_schema_id
       WHERE t.key = 'access' AND t.value = 'sales' ORDER BY 1")$path,
  c("bronze.sales", "gold.sales", "silver.sales"))
check("bare name 'sales' (no top-level schema of that name) is refused",
  refused(psql(user = "dl_admin", "SELECT __security.tag_object('sales', NULL, 'access', 'x')")), "refused")

check("nothing is waiting any more", pgq("SELECT count(*) AS n FROM __security.waiting()", "dl_admin")$n, 0)

cat("== 5. readers through DuckDB (READ_ONLY)\n")
want <- list(
  alice = c("main.regions", "silver.sales.orders", "gold.sales.revenue_by_region", "gold.sales.v_top_regions (view)"),
  bob   = c("main.regions", "gold.finance.balances"),
  carol = c("main.regions"),
  dave  = c("main.regions", "bronze.sales.orders_raw", "bronze.finance.invoices_raw", "silver.sales.orders",
            "silver.finance.invoices", "gold.sales.revenue_by_region", "gold.sales.v_top_regions (view)",
            "gold.finance.balances", "gold.finance.v_customer_balance (view)"))
want_schemas <- list(
  alice = c("main", "silver", "gold", "silver.sales", "gold.sales"),
  bob   = c("main", "gold", "gold.finance"),
  carol = c("main", "gold"),
  dave  = c("main", "bronze", "silver", "gold", "bronze.sales", "bronze.finance", "silver.sales",
            "silver.finance", "gold.sales", "gold.finance"))
for (u in names(want)) {
  d <- duck_session(u); v <- visible(d)
  check(sprintf("%-5s objects", u), v$objects, want[[u]])
  check(sprintf("%-5s schemas", u), v$schemas, want_schemas[[u]])
  if (u == "alice") {
    check("alice silver.sales.orders without ssn", v$cols("silver.sales", "orders"), c("id", "customer", "amount", "region"))
    dbExecute(d, "USE lake")
    check("alice: short name gold.sales.v_top_regions works after USE lake",
          nrow(dbGetQuery(d, "SELECT * FROM gold.sales.v_top_regions")), 1)
  }
  if (u == "bob") {
    check("bob gold.finance.balances without iban", v$cols("gold.finance", "balances"), c("customer", "balance"))
  }
  if (u == "dave") {
    check("dave silver.sales.orders with ssn", v$cols("silver.sales", "orders"), c("id", "customer", "amount", "ssn", "region"))
    check("dave can query gold.finance.v_customer_balance",
          nrow(dbGetQuery(d, "SELECT * FROM lake.gold.finance.v_customer_balance")), 1)
    check("dave sees view column comment",
          dbGetQuery(d, "SELECT comment FROM duckdb_columns() WHERE database_name = 'lake'
                         AND table_name = 'v_customer_balance' AND column_name = 'balance'")$comment,
          "open balance in EUR")
  }
  dbDisconnect(d, shutdown = TRUE)
}

cat("== 6. catalog rows, directly in PostgreSQL\n")
check("carol: ducklake_schema rows", pgq("SELECT schema_name FROM ducklake_schema", "carol")$schema_name, c("main", "gold"))
check("alice: no controlled tags readable", pgq("SELECT count(*) AS n FROM ducklake_tag WHERE key IN ('layer','access','pii')", "alice")$n, 0)
check("owner: FORCE RLS hides controlled view column tags",
      pgq("SELECT key FROM ducklake_view_column_tag", "dl_admin")$key, "comment")
check("owner cannot insert a controlled tag directly",
      refused(psql(user = "dl_admin", "INSERT INTO ducklake_tag VALUES (1, 1, NULL, 'access', 'x')")), "refused")
check("reader cannot call tag_view_column",
      refused(psql(user = "alice", "SELECT __security.tag_view_column('gold.sales','v_top_regions','x','pii','x')")), "refused")
check("reader cannot call waiting() or tag_all()",
      c(refused(psql(user = "carol", "SELECT * FROM __security.waiting()")),
        refused(psql(user = "carol", "SELECT __security.tag_all('main', 'public')"))), "refused")
check("reader cannot call schema_by_path (would reveal hidden schema ids)",
      refused(psql(user = "carol", "SELECT __security.schema_by_path('bronze.sales')")), "refused")

cat("== 7. owner DuckDB session still works\n")
d <- duck_session("dl_admin", read_only = FALSE)
dbExecute(d, "COMMENT ON COLUMN lake.gold.finance.v_customer_balance.customer IS 'customer name'")
check("owner sees all 9 tables and views", length(visible(d)$objects), 9)
dbDisconnect(d, shutdown = TRUE)
d <- duck_session("bob")
check("after the owner's COMMENT, bob still does not see gold.finance.v_customer_balance",
      "gold.finance.v_customer_balance (view)" %in% visible(d)$objects, FALSE)
dbDisconnect(d, shutdown = TRUE)

cat("== 8. rename / replace\n")
d <- duck_session("dl_admin", read_only = FALSE)
dbExecute(d, "ALTER VIEW lake.gold.finance.v_customer_balance RENAME TO v_balance")
dbDisconnect(d, shutdown = TRUE)
d <- duck_session("bob"); v <- visible(d); dbDisconnect(d, shutdown = TRUE)
check("rename keeps the view id: bob does not see gold.finance.v_balance",
      "gold.finance.v_balance (view)" %in% v$objects, FALSE)
d <- duck_session("dl_admin", read_only = FALSE)
dbExecute(d, "CREATE OR REPLACE TABLE lake.gold.finance.balances AS SELECT customer, balance, iban FROM lake.gold.finance.balances")
dbDisconnect(d, shutdown = TRUE)
d <- duck_session("carol"); v <- visible(d); dbDisconnect(d, shutdown = TRUE)
check("replaced gold.finance.balances stays hidden from carol (the schema tag still applies)",
      "gold.finance.balances" %in% v$objects, FALSE)
d <- duck_session("bob"); bal <- visible(d)$cols("gold.finance", "balances"); dbDisconnect(d, shutdown = TRUE)
check("replaced gold.finance.balances keeps its tags: bob still sees it, without iban", bal, c("customer", "balance"))

cat("== 9. new objects (tags are inherited or missing, never open by default)\n")
d <- duck_session("dl_admin", read_only = FALSE)
for (s in c(
  "CREATE TABLE lake.main.copy AS SELECT customer, iban FROM lake.gold.finance.balances",
  "CREATE VIEW lake.main.v_copy AS SELECT customer, iban AS account FROM lake.gold.finance.balances",
  "ALTER TABLE lake.main.regions ADD COLUMN remark VARCHAR")) dbExecute(d, s)
inl <- tryCatch({
  dbExecute(d, "CALL lake.set_option('data_inlining_row_limit', 10)")
  dbExecute(d, "CREATE TABLE lake.main.inl AS SELECT 1 AS a"); "ran"
}, error = function(e) if (grepl("inlining is not allowed", conditionMessage(e))) "refused" else conditionMessage(e))
check("data inlining is refused, for the owner too", inl, "refused")
dbDisconnect(d, shutdown = TRUE)
check("the new table, view and column wait for a decision",
      pgq("SELECT name FROM __security.waiting()", "dl_admin")$name, c("main.copy", "main.v_copy", "main.regions.remark"))
psql(user = "dl_admin", "SELECT __security.tag_object('main', 'copy', 'access', 'public');
                         SELECT __security.tag_object('main', 'v_copy', 'access', 'public');")
d <- duck_session("carol"); v <- visible(d)
check("carol sees the released copy", "main.copy" %in% v$objects, TRUE)
check("the copied iban got the pii tag by its name", v$cols("main", "copy"), "customer")
check("a view that names iban got the tag too, even under an alias", "main.v_copy (view)" %in% v$objects, FALSE)
check("the new column of main.regions still waits", v$cols("main", "regions"), c("code", "name"))
dbDisconnect(d, shutdown = TRUE)
psql(user = "dl_admin", "SELECT __security.accept_columns('main', 'regions')")
d <- duck_session("carol"); reg <- visible(d)$cols("main", "regions"); dbDisconnect(d, shutdown = TRUE)
check("after accept_columns() carol sees it", reg, c("code", "name", "remark"))

cat("== 10. partition values (ducklake_file_partition_value has no column_id)\n")
d <- duck_session("dl_admin", read_only = FALSE)
for (s in c(
  "CREATE TABLE lake.main.part (id INTEGER, region VARCHAR, iban VARCHAR)",
  "ALTER TABLE lake.main.part SET PARTITIONED BY (iban, bucket(8, region))",
  "INSERT INTO lake.main.part SELECT i, ['AT', 'DE'][i % 2 + 1], 'IBAN' || (i % 3) FROM range(12) t(i)",
  "ALTER TABLE lake.main.part SET PARTITIONED BY (bucket(8, region))",
  "INSERT INTO lake.main.part SELECT i, ['AT', 'DE'][i % 2 + 1], 'IBAN' || (i % 3) FROM range(12, 24) t(i)"
)) dbExecute(d, s)
dbDisconnect(d, shutdown = TRUE)
psql(user = "dl_admin", "SELECT __security.tag_object('main', 'part', 'access', 'public')")
part <- function(user) pgq("SELECT partition_value AS v FROM ducklake_file_partition_value", user)$v
check("carol sees no partition value of iban", grep("IBAN", part("carol"), value = TRUE), character())
check("carol sees the values of region, from both partition specs (6 + 2 files)", length(part("carol")), 8)
check("dave sees every value", c(length(part("dave")), sort(unique(grep("IBAN", part("dave"), value = TRUE)))),
      c("14", "IBAN0", "IBAN1", "IBAN2"))
# DuckLake skips files by their bucket() values: a missing value would drop rows without an error
for (u in c("carol", "dave")) {
  d <- duck_session(u)
  check(sprintf("%s filters by region and gets every row", u),
        dbGetQuery(d, "SELECT count(*) AS n FROM lake.main.part WHERE region = 'DE'")$n, 12)
  dbDisconnect(d, shutdown = TRUE)
}

cat("== 11. untag\n")
n <- pgq("SELECT __security.untag('pii', 'restricted') AS n", user = "dl_admin")$n
cat("  untag removed", n, "rows\n")
d <- duck_session("bob"); v <- visible(d); dbDisconnect(d, shutdown = TRUE)
check("bob sees the renamed view after untag pii", "gold.finance.v_balance (view)" %in% v$objects, TRUE)

cat(sprintf("\n%d/%d checks passed\n", sum(results), length(results)))
