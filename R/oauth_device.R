# Keycloak device-flow login for testing the DuckLake RLS as a real user.
#
#   source("R/oauth_device.R")
#   tok <- kc_device_login()          # prints a link + code; log in as alice in a browser
#   jwt_claims(tok$access_token)      # what the RLS will see: user, groups, roles, department
#   Sys.setenv(PGOAUTHTOKEN = tok$access_token)   # picked up by DuckDB's postgres_scanner
#
# Needs a PUBLIC Keycloak client with "OAuth 2.0 Device Authorization Grant"
# enabled, whose access tokens carry aud = postgres-validator (audience mapper)
# plus the groups / department claims. Client id from KC_CLIENT_ID.

kc_issuer <- function() Sys.getenv("KC_ISSUER", "https://sso-01.strigo.lab:8443/realms/strigo")

kc_device_login <- function(client_id = Sys.getenv("KC_CLIENT_ID"), scope = "openid",
                            issuer = kc_issuer()) {
  if (!nzchar(client_id)) stop("set KC_CLIENT_ID in .Renviron (public client with device grant)")
  disc <- httr2::request(paste0(issuer, "/.well-known/openid-configuration")) |>
    httr2::req_perform() |> httr2::resp_body_json()

  dev <- httr2::request(disc$device_authorization_endpoint) |>
    httr2::req_body_form(client_id = client_id, scope = scope) |>
    httr2::req_error(is_error = function(resp) FALSE) |>
    httr2::req_perform() |> httr2::resp_body_json()
  if (!is.null(dev$error)) stop("device authorization failed: ", dev$error, " - ", dev$error_description)

  message("Open ", dev$verification_uri_complete, "\n  (or ", dev$verification_uri,
          " and enter code ", dev$user_code, ")\nwaiting for the login ...")
  interval <- dev$interval %||% 5
  deadline <- Sys.time() + dev$expires_in
  repeat {
    Sys.sleep(interval)
    if (Sys.time() > deadline) stop("device code expired, start again")
    tok <- httr2::request(disc$token_endpoint) |>
      httr2::req_body_form(grant_type = "urn:ietf:params:oauth:grant-type:device_code",
                           device_code = dev$device_code, client_id = client_id) |>
      httr2::req_error(is_error = function(resp) FALSE) |>
      httr2::req_perform() |> httr2::resp_body_json()
    if (!is.null(tok$access_token)) {
      message("logged in as ", jwt_claims(tok$access_token)$preferred_username)
      return(tok)
    }
    if (identical(tok$error, "slow_down")) interval <- interval + 5
    else if (!identical(tok$error, "authorization_pending"))
      stop("token request failed: ", tok$error, " - ", tok$error_description)
  }
}

# Decode (not verify) the JWT payload - for display only; PostgreSQL verifies it.
jwt_claims <- function(token) {
  part <- strsplit(token, ".", fixed = TRUE)[[1]][2]
  part <- chartr("-_", "+/", part)
  part <- paste0(part, strrep("=", (4 - nchar(part) %% 4) %% 4))
  jsonlite::fromJSON(rawToChar(jsonlite::base64_dec(part)), simplifyVector = TRUE)
}

# The claims the RLS principals come from
token_summary <- function(token) {
  c <- jwt_claims(token)
  list(user = c$preferred_username, aud = c$aud, groups = c$groups,
       realm_roles = c$realm_access$roles, department = c$department,
       expires = as.POSIXct(c$exp, origin = "1970-01-01"))
}
