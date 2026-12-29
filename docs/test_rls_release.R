# Test of the release rules in docs/ducklake_rls.sql: what is hidden until somebody
# decides, and what exactly a decision covers.
# POLICY LOGIC ONLY, WITHOUT OAUTH (my_principals() is a stub, as in test_rls_local.R).
#
# It DROPS the database "lake" and creates roles, so it only talks to a THROWAWAY
# PostgreSQL on 127.0.0.1 with trust auth, for example:
#
#   docker run -d --rm --name rlstest -e POSTGRES_HOST_AUTH_METHOD=trust \
#     -p 127.0.0.1:55432:5432 --tmpfs /var/lib/postgresql postgres:18
#   Rscript docs/test_rls_release.R docs/ducklake_rls.sql /tmp/lakedata
#
# RLS_TEST_PORT overrides the port 55432.
# Readers: carol has no grants, dave has pii = restricted.  Writer: wendy.  Security: sam.
suppressMessages(library(DBI))
args    <- commandArgs(TRUE)
script  <- args[1]
datadir <- args[2]
repo    <- "/home/christoph/src/duckdb-v2.0.1/build/release/repository"
PORT    <- as.integer(Sys.getenv("RLS_TEST_PORT", "55432"))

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
# run statements in a fresh DuckDB with the lake attached; returns the last result
duck <- function(user, ..., options = if (user %in% c("dl_admin", "wendy")) sprintf("DATA_PATH '%s'", datadir) else "READ_ONLY") {
  d <- suppressMessages(dbConnect(duckdb::duckdb(config = list(allow_unsigned_extensions = "true"))))
  on.exit(dbDisconnect(d, shutdown = TRUE))
  for (e in c("ducklake", "postgres_scanner")) {
    dbExecute(d, sprintf("INSTALL %s FROM '%s'", e, repo)); dbExecute(d, sprintf("LOAD %s", e))
  }
  dbExecute(d, sprintf("ATTACH 'ducklake:postgres:host=127.0.0.1 port=%d dbname=lake user=%s' AS lake (%s)",
                       PORT, user, options))
  res <- NULL
  for (s in c(...)) res <- if (startsWith(s, "SELECT")) dbGetQuery(d, s) else dbExecute(d, s)
  invisible(res)
}
COLS <- "SELECT table_name || '.' || column_name AS c FROM duckdb_columns() WHERE database_name = 'lake' AND NOT internal"
sees  <- function(user, object, cols = duck(user, COLS)$c) sub("^[^.]*\\.", "", grep(paste0("^", object, "\\."), cols, value = TRUE))
wendy <- function(...) duck("wendy", ...)
sam   <- function(...) psql(user = "sam", paste(sprintf("SELECT __security.%s;", c(...)), collapse = " "))
release <- function(...) sam(sprintf("tag_object('main', '%s', 'access', 'public')", c(...)))
waiting <- function() pgq("SELECT name FROM __security.waiting()", "sam")$name
results <- c()
check <- function(label, got, want) {
  ok <- setequal(got, want)
  cat(sprintf("  [%s] %s\n", if (ok) "PASS" else "FAIL", label))
  if (!ok) cat("     got:  ", paste(got, collapse = ", "), "\n     want: ", paste(want, collapse = ", "), "\n")
  results <<- c(results, ok)
}
# TRUE if the call fails with a message that matches
fails <- function(expr, pattern) {
  msg <- tryCatch({force(expr); NA}, error = function(e) conditionMessage(e))
  if (!is.na(msg) && !grepl(pattern, msg)) cat("     other error:", msg, "\n")
  !is.na(msg) && grepl(pattern, msg)
}
install <- function() {
  psql(file = script, vars = c("catalog_owner=dl_admin", "reader_role=ducklake_user"))
  psql("CREATE OR REPLACE FUNCTION __security.my_principals() RETURNS TABLE (ptype text, pname text)
        LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
          SELECT 'user'::text, session_user::text
          UNION ALL
          SELECT x->>0, x->>1 FROM jsonb_array_elements(
            coalesce(nullif(current_setting('test.principals', true), ''), '[]')::jsonb) x
        $$")
}

psql("DROP DATABASE IF EXISTS lake", db = "postgres")
for (r in c("dl_admin LOGIN", "ducklake_user NOLOGIN", "lake_writer NOLOGIN", "lake_security NOLOGIN",
            "carol LOGIN", "dave LOGIN", "wendy LOGIN", "sam LOGIN"))
  psql(sprintf("DO $$BEGIN CREATE ROLE %s; EXCEPTION WHEN duplicate_object THEN NULL; END$$", r), db = "postgres")
psql("GRANT ducklake_user TO carol, dave; GRANT lake_writer TO wendy; GRANT lake_security TO sam", db = "postgres")
psql("CREATE DATABASE lake OWNER dl_admin", db = "postgres")
psql("ALTER ROLE dave IN DATABASE lake SET test.principals = '[[\"role\",\"pii_reader\"]]'")
unlink(datadir, recursive = TRUE); dir.create(datadir)

cat("== 1. installation on a catalog in use\n")
duck("dl_admin", "CREATE TABLE lake.orders AS SELECT 1 AS id, 'acme' AS customer, '123-45' AS ssn",
     "CREATE TABLE lake.copy_a AS SELECT id, ssn FROM lake.orders", "CREATE TABLE lake.copy_b AS SELECT id, ssn FROM lake.orders",
     "CREATE VIEW lake.v_a AS SELECT ssn AS nr FROM lake.copy_a", "CREATE TABLE lake.harmless AS SELECT 1 AS id, 'x' AS ssn")
check("the script stops while inlined data exists", fails(install(), "still holds inlined data"), TRUE)
duck("dl_admin", "CALL ducklake_flush_inlined_data('lake')")
install(); install()
check("nothing is visible before a decision", duck("carol", COLS)$c, character())
check("everything waits", waiting(), paste0("main.", c("orders", "copy_a", "copy_b", "v_a", "harmless")))

cat("== 2. the order of decisions makes no difference\n")
psql(user = "sam", "INSERT INTO __security.controlled_keys VALUES ('pii');
                    INSERT INTO __security.grants VALUES ('role', 'pii_reader', 'pii', 'restricted')")
release("copy_a", "v_a")                                       # released before ssn is protected
sam("tag_column('main', 'harmless', 'ssn', 'pii', 'public')")  # an explicit decision
sam("tag_column('main', 'orders', 'ssn', 'pii', 'restricted')")
release("orders", "copy_b", "harmless")                        # released after it
carol <- duck("carol", COLS)$c; dave <- duck("dave", COLS)$c
check("carol: orders without ssn", sees(object = "orders", cols = carol), c("id", "customer"))
check("carol: ssn hidden in a table released afterwards", sees(object = "copy_b", cols = carol), "id")
check("carol: ssn hidden in a table released before", sees(object = "copy_a", cols = carol), "id")
check("carol: a view released before, with ssn in its text, is hidden", sees(object = "v_a", cols = carol), character())
check("carol: the decision pii = public stays", sees(object = "harmless", cols = carol), c("id", "ssn"))
check("dave sees ssn everywhere", c(sees(object = "copy_a", cols = dave), sees(object = "v_a", cols = dave)), c("id", "ssn", "nr"))
sam("tag_column('main', 'copy_b', 'ssn', 'pii', 'special')")
check("an explicit value replaces the one set by name",
      pgq("SELECT g.value FROM ducklake_column_tag g JOIN ducklake_table t USING (table_id) WHERE t.table_name = 'copy_b' AND g.key = 'pii'")$value, "special")
check("a name with two values needs both, in old copies", sees("dave", "copy_a"), "id")
wendy("CREATE TABLE lake.copy_c AS SELECT id, ssn FROM lake.orders"); release("copy_c")
check("and in new ones", sees("dave", "copy_c"), "id")
sam("untag('pii', 'special')", "tag_column('main', 'copy_b', 'ssn', 'pii', 'restricted')")
check("back to one value", c(sees("dave", "copy_a"), sees("dave", "copy_c")), c("id", "ssn"))

cat("== 3. a release covers what was there, not what comes later\n")
wendy("CREATE TABLE lake.t AS SELECT 1 AS id, {'k': 1} AS person"); release("t")
wendy("ALTER TABLE lake.t ADD COLUMN extra INTEGER")
check("a new column waits", sees("carol", "t"), c("id", "person"))
sam("accept_columns('main', 't')"); check("until it is accepted", sees("carol", "t"), c("id", "person", "extra"))
wendy("ALTER TABLE lake.t ADD COLUMN person.note VARCHAR")
check("a new STRUCT field: the whole column waits", sees("carol", "t"), c("id", "extra"))
check("and is listed", waiting(), "main.t.person")
sam("accept_columns('main', 't')"); check("until it is accepted", sees("carol", "t"), c("id", "person", "extra"))
wendy("CREATE OR REPLACE TABLE lake.t AS SELECT 1 AS id, {'k': 1, 'note': 'a'} AS person, 2 AS extra")
check("replaced with the same fields: stays released", sees("carol", "t"), c("id", "person", "extra"))
wendy("CREATE OR REPLACE TABLE lake.t AS SELECT 1 AS id, {'k': 1, 'note': 'a', 'x': 1} AS person, 2 AS extra")
check("replaced with one more STRUCT field: the column waits", sees("carol", "t"), c("id", "extra"))
wendy("CREATE TABLE lake.st AS SELECT 1 AS id, {'ssn': 'secret'} AS person, [1] AS l, MAP {'a': 1} AS m")
check("waiting() shows the fields inside a STRUCT",
      grepl("ssn", pgq("SELECT content FROM __security.waiting() WHERE name = 'main.st'", "sam")$content), TRUE)
release("st")
check("a STRUCT with a protected name inside gets the tag", sees("carol", "st"), c("id", "l", "m"))
check("and is visible with the grant", sees("dave", "st"), c("id", "person", "l", "m"))

wendy("CREATE TABLE lake.other AS SELECT 1 AS id, 'x' AS person", "CREATE OR REPLACE TABLE lake.st AS SELECT * FROM lake.st",
      "CREATE TABLE lake.other2 AS SELECT 1 AS id, 'x' AS person"); release("other", "other2")
check("but the name of that STRUCT is not protected elsewhere", c(sees("carol", "other"), sees("carol", "other2")), c("id", "person"))

cat("== 4. a release covers what waiting() showed: no dropped columns\n")
wendy("CREATE TABLE lake.h AS SELECT 1 AS id, 5000 AS salary")
snap <- pgq("SELECT max(snapshot_id) AS s FROM ducklake_snapshot")$s
wendy("ALTER TABLE lake.h DROP COLUMN salary", "ALTER TABLE lake.h RENAME COLUMN id TO nr"); release("h")
old <- function(user, tbl, s) names(duck(user, sprintf("SELECT * FROM lake.%s AT (VERSION => %d)", tbl, s)))
check("time travel does not show a column dropped before the release", old("carol", "h", snap), "id")
wendy("ALTER TABLE lake.h ADD COLUMN tmp INTEGER"); snap <- pgq("SELECT max(snapshot_id) AS s FROM ducklake_snapshot")$s
wendy("ALTER TABLE lake.h DROP COLUMN tmp", "ALTER TABLE lake.h ADD COLUMN ok INTEGER"); sam("accept_columns('main', 'h')")
check("accept_columns() accepts only columns that are still there", old("carol", "h", snap), "nr")
check("and those", sees("carol", "h"), c("nr", "ok"))

wendy("CREATE TABLE lake.hs AS SELECT 1 AS id, {'k': 1, 'pin': 7} AS p")
snap <- pgq("SELECT max(snapshot_id) AS s FROM ducklake_snapshot")$s
wendy("ALTER TABLE lake.hs DROP COLUMN p.pin"); release("hs")
check("the same for a dropped STRUCT field",
      names(duck("carol", sprintf("SELECT p FROM lake.hs AT (VERSION => %d)", snap))$p), "k")

cat("== 5. views\n")
wendy("CREATE VIEW lake.v AS SELECT id FROM lake.orders"); release("v")
check("released view", sees("carol", "v"), "id")
wendy("CREATE OR REPLACE VIEW lake.v AS SELECT id FROM lake.orders")
check("same text again: stays released", sees("carol", "v"), "id")
sam("tag_view_column('main', 'v', 'id', 'pii', 'restricted')"); check("a view column tag hides it", sees("carol", "v"), character())
sam("tag_view_column('main', 'v', 'id', 'pii', 'public')"); check("public replaces it, as for tables", sees("carol", "v"), "id")
wendy("CREATE OR REPLACE VIEW lake.v AS SELECT id, customer FROM lake.orders")
check("other text: waits again", sees("carol", "v"), character())

cat("== 6. nobody gets around the decisions\n")
denied <- function(user, sql) fails(psql(user = user, sql), "permission denied|must be owner|row-level security")
wendy("ALTER TABLE lake.orders ADD COLUMN remark VARCHAR")
check("review cannot be removed for the whole catalog at once", fails(sam("untag('review', 'required')"), "review"), TRUE)
check("so the column still waits", sees("carol", "orders"), c("id", "customer"))
check("the writer cannot release", denied("wendy", "SELECT __security.tag_object('main', 'v', 'access', 'public')"), TRUE)
check("the writer cannot switch off a trigger", denied("wendy", "ALTER TABLE ducklake_table DISABLE TRIGGER ducklake_new_table"), TRUE)
psql(user = "wendy", "DELETE FROM ducklake_tag WHERE key <> 'comment'; DELETE FROM ducklake_column_tag WHERE key <> 'comment'")
check("the writer cannot delete classification", sees("carol", "orders"), c("id", "customer"))
check("the security role cannot write data", denied("sam", "DELETE FROM ducklake_table"), TRUE)
may_call <- function() pgq("SELECT p.proname FROM pg_proc p WHERE p.pronamespace = '__security'::regnamespace
                            AND has_function_privilege('carol', p.oid, 'EXECUTE')")$proname
readers <- c("reader_role", "catalog_owner", "writer_role", "jsonb_setting", "my_principals", "is_controlled", "my_tags",
             "denied_objects", "visible_schemas", "hidden_columns", "visible_tables", "denied_view_columns", "visible_views",
             "visible_macros", "visible_objects", "has_access_tag")
check("readers can call only what the policies need", may_call(), readers)
before <- duck("carol", COLS)$c; install()
check("also after a new run of the script", may_call(), readers)
check("which changes nothing for readers", duck("carol", COLS)$c, before)

cat(sprintf("\n%d/%d checks passed\n", sum(results), length(results)))
if (!all(results)) quit(status = 1)
