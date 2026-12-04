# DuckLake RLS test app on miniHost
#
# Shows what the catalog's row-level security lets the person viewing the app
# see, using that person's own Keycloak login:
#
#   browser ─► miniHost (Keycloak login) ─► X-Platform-Access-Token header
#           ─► this app ─► DuckDB: SET pg_oauth_token, ATTACH ducklake:postgres
#           ─► PostgreSQL on db-01: OAUTHBEARER; pg_oauth_keycloak validates the
#              token and exports its claims ─► RLS filters the DuckLake catalog
#
# platform.toml sets [app] forward_access_token = true (the server needs
# PLATFORM_FORWARD_ACCESS_TOKENS=true). db-02 has no AVX2, so DuckDB's official
# extension builds crash there: the self-built v2.0.1 extensions are installed
# in /data/duckdb-ext. Setup and test: app/README.md.

library(shiny)
library(bslib)
library(DBI)

env <- function(name, default = "") {
  v <- Sys.getenv(name)
  if (nzchar(v)) v else default
}

cfg <- list(
  pg_host         = env("PG_HOST", "db-01.strigo.lab"),
  pg_database     = env("PG_DATABASE", "pgoauthducklake"),
  oauth_issuer    = env("OAUTH_ISSUER", "https://sso-01.strigo.lab:8443/realms/strigo"),
  oauth_client_id = env("OAUTH_CLIENT_ID", "postgres-validator"),
  ext_dir         = env("DUCKDB_EXTENSION_DIR", "/data/duckdb-ext"),
  ca_file         = env("CA_CERT_FILE", "/app/app/strigo-lab-ca.crt"),  # FreeIPA CA, for MinIO
  s3_endpoint     = env("S3_ENDPOINT"),
  s3_region       = env("S3_REGION", "us-east-1")
)

# ---- token ------------------------------------------------------------------

# Decoded, not verified: for display only. PostgreSQL verifies the token.
jwt_claims <- function(token) {
  part <- strsplit(token, ".", fixed = TRUE)[[1]][2]
  part <- chartr("-_", "+/", part)
  part <- paste0(part, strrep("=", (4 - nchar(part) %% 4) %% 4))
  jsonlite::fromJSON(rawToChar(jsonlite::base64_dec(part)), simplifyVector = FALSE)
}

token_summary <- function(token) {
  cl <- jwt_claims(token)
  flat <- function(x) if (length(x)) paste(unlist(x), collapse = ", ") else ""
  list(
    preferred_username = cl$preferred_username %||% "",
    aud                = flat(cl$aud),
    azp                = cl$azp %||% "",
    typ                = cl$typ %||% "",
    iss                = cl$iss %||% "",
    groups             = flat(cl$groups),
    realm_roles        = flat(cl$realm_access$roles),
    department         = flat(cl$department),
    scope              = cl$scope %||% "",
    # client roles; Keycloak adds each of these clients to aud ("audience resolve")
    resource_access    = flat(names(cl$resource_access)),
    expires_in_seconds = as.integer(cl$exp - as.numeric(Sys.time()))
  )
}

# ---- DuckLake as the viewer ------------------------------------------------------

lake_open <- function(user, token) {
  con <- dbConnect(duckdb::duckdb(config = list(
    allow_unsigned_extensions    = "true",   # self-built extensions are unsigned
    autoinstall_known_extensions = "false",  # never download the official (AVX2) builds
    extension_directory          = cfg$ext_dir,
    secret_directory             = file.path(tempdir(), "duckdb-secrets"))))
  opened <- FALSE
  on.exit(if (!opened) dbDisconnect(con, shutdown = TRUE))
  q <- function(x) as.character(dbQuoteString(con, x))

  for (ext in c("ducklake", "postgres_scanner", "httpfs")) dbExecute(con, paste("LOAD", ext))
  if (file.exists(cfg$ca_file)) dbExecute(con, paste("SET ca_cert_file =", q(cfg$ca_file)))
  # The viewer's token for every PostgreSQL connection of this DuckDB instance,
  # including the catalog connection DuckLake opens. Per instance, unlike the
  # process-wide PGOAUTHTOKEN, so concurrent sessions can't mix tokens.
  dbExecute(con, paste("SET GLOBAL pg_oauth_token =", q(token)))

  if (nzchar(cfg$s3_endpoint) && nzchar(Sys.getenv("S3_ACCESS_KEY"))) {
    dbExecute(con, sprintf(
      "CREATE SECRET lake_s3 (TYPE s3, KEY_ID %s, SECRET %s, ENDPOINT %s, REGION %s,
                              URL_STYLE 'path', USE_SSL %s)",
      q(Sys.getenv("S3_ACCESS_KEY")), q(Sys.getenv("S3_SECRET_KEY")),
      q(sub("^https?://", "", sub("/+$", "", cfg$s3_endpoint))), q(cfg$s3_region),
      tolower(!grepl("^http://", cfg$s3_endpoint))))
  }

  dsn <- sprintf("ducklake:postgres:host=%s dbname=%s user=%s sslmode=require oauth_issuer=%s oauth_client_id=%s",
                 cfg$pg_host, cfg$pg_database, user, cfg$oauth_issuer, cfg$oauth_client_id)
  dbExecute(con, sprintf("ATTACH %s AS lake (READ_ONLY)", q(dsn)))
  opened <- TRUE
  con
}

pg_query <- function(con, sql) {
  dbGetQuery(con, sprintf("FROM postgres_query('__ducklake_metadata_lake', %s)",
                          as.character(dbQuoteString(con, sql))))
}

# Full schema paths: duckdb_tables() only has the last part of a nested schema.
lake_objects <- function(con) dbGetQuery(con, "
  WITH s AS (SELECT oid, coalesce(parent_schema || '.', '') || schema_name AS path
             FROM duckdb_schemas() WHERE database_name = 'lake')
  SELECT s.path AS schema_path, t.table_name AS name, 'table' AS kind
  FROM duckdb_tables() t JOIN s ON s.oid = t.schema_oid WHERE t.database_name = 'lake'
  UNION ALL
  SELECT s.path, v.view_name, 'view'
  FROM duckdb_views() v JOIN s ON s.oid = v.schema_oid
  WHERE v.database_name = 'lake' AND NOT v.internal
  ORDER BY ALL")

short_error <- function(e, n = 300) substr(gsub("\\s+", " ", conditionMessage(e)), 1, n)

# Columns and row count of every visible table and view. A view that uses a
# hidden column fails to bind: that is the RLS failing closed.
object_checks <- function(con, objs) {
  if (!nrow(objs)) return(data.frame(object = character(), kind = character(),
                                     columns = character(), rows = character()))
  do.call(rbind, lapply(seq_len(nrow(objs)), function(i) {
    parts <- c("lake", strsplit(objs$schema_path[i], ".", fixed = TRUE)[[1]], objs$name[i])
    ref <- paste(vapply(parts, function(p) as.character(dbQuoteIdentifier(con, p)), ""), collapse = ".")
    cols <- tryCatch(paste(dbGetQuery(con, paste("DESCRIBE", ref))$column_name, collapse = ", "),
                     error = function(e) paste("error:", short_error(e)))
    rows <- tryCatch(as.character(dbGetQuery(con, paste("SELECT count(*) AS n FROM", ref))$n),
                     error = function(e) paste("error:", short_error(e)))
    data.frame(object = paste(objs$schema_path[i], objs$name[i], sep = "."), kind = objs$kind[i],
               columns = cols, rows = rows)
  }))
}

# Everything the page shows, as one list (also rendered as JSON for the e2e test).
run_checks <- function(user, token) {
  res <- list(user = user, checked_at = format(Sys.time(), "%Y-%m-%d %H:%M:%S %Z"),
              ok = FALSE, error = NULL, token = NULL, pg_session = NULL, principals = NULL,
              objects = NULL)
  if (!nzchar(token)) {
    res$error <- paste("No access token in X-Platform-Access-Token. Log in with Keycloak",
                       "(local accounts have none), and check forward_access_token in",
                       "platform.toml and PLATFORM_FORWARD_ACCESS_TOKENS on the server.")
    return(res)
  }
  res$token <- tryCatch(token_summary(token), error = function(e) list(error = short_error(e)))
  if (!grepl("^[A-Za-z0-9._@-]+$", user)) {
    res$error <- sprintf("Unexpected user name %s", encodeString(user, quote = "'"))
    return(res)
  }
  con <- tryCatch(lake_open(user, token), error = function(e) {
    res$error <<- paste("ATTACH failed:", short_error(e, 2000))
    message("ATTACH as ", user, " failed: ", conditionMessage(e))   # app log
    NULL
  })
  if (is.null(con)) return(res)
  on.exit(dbDisconnect(con, shutdown = TRUE))
  res$pg_session <- tryCatch(
    pg_query(con, "SELECT current_user::text AS current_user, system_user::text AS system_user"),
    error = function(e) data.frame(error = short_error(e)))
  res$principals <- tryCatch(pg_query(con, "SELECT * FROM __security.my_principals()"),
                             error = function(e) data.frame(error = short_error(e)))
  res$objects <- tryCatch(object_checks(con, lake_objects(con)),
                          error = function(e) data.frame(error = short_error(e)))
  res$ok <- TRUE
  res
}

# ---- UI -------------------------------------------------------------------------

ui <- page_fillable(
  theme = bs_theme(version = 5),
  title = "DuckLake RLS as you",
  h3("DuckLake catalog, seen with your own Keycloak token"),
  uiOutput("status"),
  layout_columns(
    col_widths = c(4, 8),
    card(card_header("Your token (decoded, as PostgreSQL gets it)"), tableOutput("claims")),
    card(card_header("Your PostgreSQL session"), tableOutput("pg_session"),
         card_header("Principals the RLS uses (__security.my_principals())"), tableOutput("principals"))
  ),
  card(card_header("Catalog objects you can see: columns and row counts"), tableOutput("objects")),
  accordion(open = FALSE, accordion_panel("Raw result (JSON)", verbatimTextOutput("result_json")))
)

server <- function(input, output, session) {
  # Shiny reads the headers once, from the request that opens the session; the
  # token is fresh now, so use it right away.
  req <- session$request
  res <- run_checks(user = req$HTTP_X_PLATFORM_USER %||% "", token = req$HTTP_X_PLATFORM_ACCESS_TOKEN %||% "")

  output$status <- renderUI({
    if (is.null(res$error)) {
      div(class = "alert alert-success", sprintf("Attached as %s at %s.", res$user, res$checked_at))
    } else {
      div(class = "alert alert-danger", res$error)
    }
  })
  output$claims <- renderTable(if (length(res$token))
    data.frame(claim = names(res$token), value = vapply(res$token, as.character, "")))
  output$pg_session <- renderTable(res$pg_session)
  output$principals <- renderTable(res$principals)
  output$objects <- renderTable(res$objects)
  output$result_json <- renderText(jsonlite::toJSON(res, auto_unbox = TRUE, null = "null",
                                                    dataframe = "rows", pretty = TRUE))
  outputOptions(output, "result_json", suspendWhenHidden = FALSE)  # read by the e2e test
}

shinyApp(ui, server)
