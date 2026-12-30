-- ============================================================================
-- ducklake_rls.sql — tag-driven visibility for a DuckLake catalog in PostgreSQL
--
-- Tested: PostgreSQL 18.7, DuckDB 2.0.1, DuckLake spec 1.1, without OAuth
--         (test_rls_local.R, test_rls_release.R).  Earlier versions also ran with
--         pg_oauth_keycloak, on PostgreSQL 19.0 and DuckDB 1.5.6 (docs/README.md).
--
-- Prerequisites
--   * pg_oauth_keycloak (hardened build) as oauth validator AND in
--     shared_preload_libraries; readers log in via OAuth.
--   * the DuckLake catalog lives in schema "public" of this database and is
--     owned by :catalog_owner (the role DuckDB writers / admins use).
--   * readers are members of :reader_role and ATTACH ... (READ_ONLY).
--   * jobs that write should be members of :writer_role: it changes rows but owns
--     nothing, so it can neither switch off the triggers nor decide on tags.
--   * :security_role decides: tags and grants.  :catalog_owner can do both and is
--     needed for installation and DuckLake upgrades.
--
-- Model
--   Classification tags are ordinary DuckLake tags whose key is listed in
--   __security.controlled_keys:
--      ducklake_tag             (object_id = schema_id | table_id | view_id, key, value)
--      ducklake_column_tag      (table_id, column_id, key, value)
--      ducklake_view_column_tag (view_id, column_name, key, value)   -- spec >= 1.1
--   __security.grants (principal_type, principal, tag_key, tag_value):
--      principal_type ∈ user | group | role | department, taken from the
--      validator-written session GUCs (groups_json, roles_json,
--      session_claims->department) and system_user.
--
--   A table, view or macro is visible when it has an "access" tag OF ITS OWN
--   and EVERY controlled tag on it is matched by a grant to one of the
--   session's principals.  No access tag = hidden, so new objects stay hidden
--   until somebody decides (__security.waiting() lists them).
--   Schemas and columns need no tag; a tag on them only restricts.
--   The value "public" is granted to every reader, e.g. access=public.
--   Tags are evaluated across ALL snapshots (begin/end ignored), so time
--   travel to before an object was classified cannot reveal it.
--
--   Nested schemas (spec >= 1.1, lake.bronze.sales.orders): a schema is
--   visible only if it AND all its parent schemas are.  Helpers take schema
--   paths ('bronze.sales'); a bare name that exists under several parents is
--   resolved as a top-level schema only.
--
--   Views: a table column is a catalog row (ducklake_column), so hiding that
--   row removes the column.  A view's columns are not catalog rows — DuckDB
--   derives them by binding ducklake_view.sql — so a view column cannot be
--   removed.  A controlled tag on a view column that is not granted hides
--   the WHOLE view instead (fail closed).
--
--   Inheritance (triggers at commit, section "Inheritance"): a replaced table
--   or an unchanged view keeps its tags, new columns and STRUCT fields wait for a
--   decision, a column with the name of a protected one gets the same tags.  A
--   release covers what waiting() shows, nothing else.  What cannot be seen
--   here: protected values written into an open column that already exists.
--
--   Data inlining is forbidden for the whole catalog (section "No data inlining").
--
--   Principals exist only when system_user starts with 'oauth:' — a
--   password/peer/cert session cannot forge that, even if it could set the
--   GUCs.
--
-- Why controlled tags are hidden from EVERY DuckDB session (FORCE RLS):
--   DuckDB 1.5.6's ducklake extension refuses to load a catalog that contains
--   non-'comment' column tags ("Only comment tags are supported for columns
--   currently") — also for the catalog owner.  DuckDB 2.0.1 accepts them, but
--   hiding them still keeps classification under the control of the
--   __security helpers: the owner's DuckDB sessions can neither see nor add,
--   change or end controlled tags.  So the classification rows are only
--   visible to the BYPASSRLS role that owns the predicate functions.
--   Use __security.tag_object() / tag_column() / tag_view_column() to classify,
--   __security.tag_all() for every undecided object of a schema.
--
-- Run as superuser in the DuckLake catalog database:
--   psql -d lake -v catalog_owner=lake_owner -v reader_role=lake_reader -f ducklake_rls.sql
--   optional: -v writer_role=lake_writer -v security_role=lake_security  (these are the defaults)
-- ============================================================================
\set ON_ERROR_STOP on
\if :{?writer_role}
\else
\set writer_role lake_writer
\endif
\if :{?security_role}
\else
\set security_role lake_security
\endif
SET client_min_messages = warning;
BEGIN;

SELECT format('CREATE ROLE %I NOLOGIN', :'reader_role')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'reader_role') \gexec
SELECT format('CREATE ROLE %I NOLOGIN', r) FROM unnest(ARRAY[:'writer_role', :'security_role']) r
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) \gexec
-- owns everything in __security; BYPASSRLS so the predicates see all tags
SELECT 'CREATE ROLE __security_admin NOLOGIN BYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '__security_admin') \gexec

CREATE SCHEMA IF NOT EXISTS __security AUTHORIZATION __security_admin;
REVOKE ALL ON SCHEMA __security FROM PUBLIC;
GRANT USAGE ON SCHEMA __security TO :"reader_role", :"catalog_owner", :"writer_role", :"security_role";

GRANT USAGE ON SCHEMA public TO __security_admin, :"reader_role", :"writer_role";
GRANT SELECT ON ALL TABLES IN SCHEMA public TO __security_admin;
GRANT INSERT, DELETE ON public.ducklake_tag, public.ducklake_column_tag TO __security_admin;

-- DuckLake spec >= 1.1 has per-view-column tags.  Re-run this script after a
-- catalog upgrade from 1.0 so the view-column parts below get installed.
SELECT to_regclass('public.ducklake_view_column_tag') IS NOT NULL AS has_view_column_tag \gset
\if :has_view_column_tag
GRANT INSERT, DELETE ON public.ducklake_view_column_tag TO __security_admin;
\endif
-- DuckLake spec >= 1.1 also has nested schemas (lake.bronze.sales.orders):
-- ducklake_schema.parent_schema_id.
SELECT EXISTS (SELECT 1 FROM pg_attribute
               WHERE attrelid = to_regclass('public.ducklake_schema')
                 AND attname = 'parent_schema_id' AND NOT attisdropped) AS has_nested_schemas \gset
ALTER DEFAULT PRIVILEGES FOR ROLE :"catalog_owner" IN SCHEMA public
    GRANT SELECT ON TABLES TO __security_admin;

SET LOCAL ROLE __security_admin;

CREATE TABLE IF NOT EXISTS __security.controlled_keys (
    key text PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS __security.grants (
    principal_type text NOT NULL CHECK (principal_type IN ('user','group','role','department')),
    principal      text NOT NULL,
    tag_key        text NOT NULL REFERENCES __security.controlled_keys(key),
    tag_value      text NOT NULL,
    PRIMARY KEY (principal_type, principal, tag_key, tag_value)
);
-- "access" is what every table, view and macro needs.  "review" is set by the
-- triggers and can never be granted.
INSERT INTO __security.controlled_keys VALUES ('access'), ('review') ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS __security.tag_log (
    at timestamptz NOT NULL DEFAULT now(), by_role name NOT NULL DEFAULT session_user,
    by_identity text DEFAULT system_user, action text, object text, column_name text, key text, value text
);
-- tags that were set because of the name only; column_id 0: the whole view table_id
CREATE TABLE IF NOT EXISTS __security.tagged_by_name (
    table_id bigint, column_id bigint, key text, value text, PRIMARY KEY (table_id, column_id, key, value)
);
REVOKE ALL ON __security.controlled_keys, __security.grants, __security.tag_log, __security.tagged_by_name FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON __security.controlled_keys, __security.grants
    TO :"catalog_owner", :"security_role";
GRANT SELECT ON __security.tag_log TO :"catalog_owner", :"security_role";

SELECT format('CREATE OR REPLACE FUNCTION __security.reader_role() RETURNS name '
              'LANGUAGE sql IMMUTABLE AS %L', format('SELECT %L::name', :'reader_role')) \gexec
SELECT format('CREATE OR REPLACE FUNCTION __security.catalog_owner() RETURNS name '
              'LANGUAGE sql IMMUTABLE AS %L', format('SELECT %L::name', :'catalog_owner')) \gexec
SELECT format('CREATE OR REPLACE FUNCTION __security.writer_role() RETURNS name '
              'LANGUAGE sql IMMUTABLE AS %L', format('SELECT %L::name', :'writer_role')) \gexec

-- ---------------------------------------------------------------------------
-- Session principals (from pg_oauth_keycloak GUCs)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION __security.jsonb_setting(name text, dflt jsonb)
RETURNS jsonb LANGUAGE sql STABLE PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $$
    SELECT coalesce(nullif(current_setting(name, true), '')::jsonb, dflt)
$$;

CREATE OR REPLACE FUNCTION __security.my_principals()
RETURNS TABLE (ptype text, pname text)
LANGUAGE sql STABLE PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $$
    WITH dept AS (SELECT __security.jsonb_setting('oauth_keycloak.session_claims', '{}') -> 'department' AS d)
    SELECT p.* FROM (
        SELECT 'user'::text, substr(system_user, 7)
        UNION ALL
        SELECT 'group', g FROM jsonb_array_elements_text(
            __security.jsonb_setting('oauth_keycloak.session_groups_json', '[]')) g
        UNION ALL
        SELECT 'role', r FROM jsonb_array_elements_text(
            __security.jsonb_setting('oauth_keycloak.session_roles_json', '[]')) r
        UNION ALL
        SELECT 'department', x FROM dept,
            LATERAL jsonb_array_elements_text(
                CASE jsonb_typeof(d) WHEN 'array'  THEN d
                                     WHEN 'string' THEN jsonb_build_array(d)
                                     ELSE '[]' END) x
    ) p
    WHERE system_user LIKE 'oauth:%'
      AND current_setting('oauth_keycloak.authenticated', true) = 'on'
$$;

CREATE OR REPLACE FUNCTION __security.is_controlled(k text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM __security.controlled_keys WHERE key = k)
$$;

-- every (key, value) this session may see
CREATE OR REPLACE FUNCTION __security.my_tags()
RETURNS TABLE (key text, value text) LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp SET jit = off AS $$
    SELECT g.tag_key, g.tag_value FROM __security.grants g
      JOIN __security.my_principals() p ON g.principal_type = p.ptype AND g.principal = p.pname
     WHERE g.tag_key <> 'review'
    UNION
    SELECT ck.key, 'public' FROM __security.controlled_keys ck WHERE ck.key <> 'review'
$$;

-- ---------------------------------------------------------------------------
-- Visibility.  Each function returns the whole set, and the policies compare
-- with "IN (SELECT ...)": PostgreSQL then works it out once per query and not
-- once per catalog row.  DuckLake sends many catalog queries per user query.
-- "jit = off": compiling took 100 to 300 ms per query, the query itself 10 ms.
-- ---------------------------------------------------------------------------
-- objects with a controlled tag that is not granted, whatever kind they are
CREATE OR REPLACE FUNCTION __security.denied_objects()
RETURNS SETOF bigint LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp SET jit = off AS $$
    SELECT DISTINCT t.object_id FROM public.ducklake_tag t
      JOIN __security.controlled_keys ck ON ck.key = t.key
     WHERE ((t.key, t.value) IN (SELECT m.key, m.value FROM __security.my_tags() m)) IS NOT TRUE
$$;

-- schemas without such a tag on themselves or on a schema above (nested
-- schemas, spec >= 1.1: a tag on lake.bronze hides everything below it)
\if :has_nested_schemas
CREATE OR REPLACE FUNCTION __security.visible_schemas()
RETURNS SETOF bigint LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp SET jit = off AS $$
    WITH RECURSIVE hidden(schema_id) AS (
        SELECT __security.denied_objects()
        UNION
        SELECT s.schema_id FROM public.ducklake_schema s JOIN hidden h ON s.parent_schema_id = h.schema_id
    )
    SELECT DISTINCT schema_id FROM public.ducklake_schema WHERE schema_id NOT IN (SELECT schema_id FROM hidden)
$$;
\else
CREATE OR REPLACE FUNCTION __security.visible_schemas()
RETURNS SETOF bigint LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp SET jit = off AS $$   -- spec 1.0: flat
    SELECT DISTINCT schema_id FROM public.ducklake_schema WHERE schema_id NOT IN (SELECT __security.denied_objects())
$$;
\endif

-- columns with a controlled tag that is not granted, and the fields inside them
CREATE OR REPLACE FUNCTION __security.hidden_columns()
RETURNS TABLE (table_id bigint, column_id bigint) LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp SET jit = off AS $$
    WITH RECURSIVE hidden(table_id, column_id) AS (
        SELECT t.table_id, t.column_id FROM public.ducklake_column_tag t
          JOIN __security.controlled_keys ck ON ck.key = t.key
         WHERE ((t.key, t.value) IN (SELECT m.key, m.value FROM __security.my_tags() m)) IS NOT TRUE
        UNION
        SELECT c.table_id, c.column_id FROM public.ducklake_column c
          JOIN hidden h ON c.table_id = h.table_id AND c.parent_column = h.column_id
    )
    SELECT h.table_id, h.column_id FROM hidden h
$$;

CREATE OR REPLACE FUNCTION __security.visible_tables()
RETURNS SETOF bigint LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp SET jit = off AS $$
    WITH hidden AS MATERIALIZED (SELECT h.table_id, h.column_id FROM __security.hidden_columns() h),
    -- One table without any visible column and DuckLake refuses the WHOLE catalog
    -- ("does not have any columns"), so hide the table instead.
    empty AS (
        SELECT c.table_id FROM public.ducklake_column c
          JOIN (SELECT t.table_id, CASE WHEN bool_or(t.end_snapshot IS NULL) THEN NULL ELSE max(t.end_snapshot) END AS e
                  FROM public.ducklake_table t WHERE t.table_id IN (SELECT h.table_id FROM hidden h) GROUP BY 1) l
            ON l.table_id = c.table_id AND c.end_snapshot IS NOT DISTINCT FROM l.e
         WHERE c.parent_column IS NULL
         GROUP BY 1 HAVING bool_and((c.table_id, c.column_id) IN (SELECT h.table_id, h.column_id FROM hidden h))
    )
    SELECT t.table_id FROM public.ducklake_table t
     WHERE t.table_id IN (SELECT object_id FROM public.ducklake_tag WHERE key = 'access')   -- somebody has decided
       AND t.table_id NOT IN (SELECT __security.denied_objects())
       AND t.table_id NOT IN (SELECT empty.table_id FROM empty)
     GROUP BY 1 HAVING bool_and(t.schema_id IN (SELECT __security.visible_schemas()))
$$;

-- ducklake_file_partition_value holds partition values in clear text and has no
-- column_id.  Which column a value belongs to is recorded in the partition spec
-- the file was written with.  Only for tables with a hidden column: the values
-- that belong to a visible column.  A value without a known column stays hidden.
CREATE OR REPLACE FUNCTION __security.visible_partition_values()
RETURNS TABLE (data_file_id bigint, partition_key_index bigint) LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp SET jit = off AS $$
    WITH hidden AS MATERIALIZED (SELECT h.table_id, h.column_id FROM __security.hidden_columns() h)
    SELECT f.data_file_id, p.partition_key_index FROM public.ducklake_data_file f
      JOIN public.ducklake_partition_column p ON p.partition_id = f.partition_id AND p.table_id = f.table_id
     WHERE f.table_id IN (SELECT h.table_id FROM hidden h)
       AND (p.table_id, p.column_id) NOT IN (SELECT h.table_id, h.column_id FROM hidden h)
$$;

-- A view's columns are derived from its SQL, not stored as rows, so a view
-- column that is not granted hides the whole view.
\if :has_view_column_tag
CREATE OR REPLACE FUNCTION __security.denied_view_columns()
RETURNS SETOF bigint LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp SET jit = off AS $$
    SELECT DISTINCT t.view_id FROM public.ducklake_view_column_tag t
      JOIN __security.controlled_keys ck ON ck.key = t.key
     WHERE ((t.key, t.value) IN (SELECT m.key, m.value FROM __security.my_tags() m)) IS NOT TRUE
$$;
\else
CREATE OR REPLACE FUNCTION __security.denied_view_columns()
RETURNS SETOF bigint LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp SET jit = off AS $$ SELECT NULL::bigint WHERE false $$;   -- spec 1.0: no view column tags
\endif

CREATE OR REPLACE FUNCTION __security.visible_views()
RETURNS SETOF bigint LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp SET jit = off AS $$
    SELECT v.view_id FROM public.ducklake_view v
     WHERE v.view_id IN (SELECT object_id FROM public.ducklake_tag WHERE key = 'access')
       AND v.view_id NOT IN (SELECT __security.denied_objects())
       AND v.view_id NOT IN (SELECT __security.denied_view_columns())
     GROUP BY 1 HAVING bool_and(v.schema_id IN (SELECT __security.visible_schemas()))
$$;

CREATE OR REPLACE FUNCTION __security.visible_macros()
RETURNS SETOF bigint LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp SET jit = off AS $$
    SELECT m.macro_id FROM public.ducklake_macro m
     WHERE m.macro_id IN (SELECT object_id FROM public.ducklake_tag WHERE key = 'access')
       AND m.macro_id NOT IN (SELECT __security.denied_objects())
     GROUP BY 1 HAVING bool_and(m.schema_id IN (SELECT __security.visible_schemas()))
$$;

CREATE OR REPLACE FUNCTION __security.visible_objects()
RETURNS SETOF bigint LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp SET jit = off AS $$
    SELECT __security.visible_schemas() UNION SELECT __security.visible_tables()
    UNION SELECT __security.visible_views() UNION SELECT __security.visible_macros()
$$;

-- has somebody decided who may see this table, view or macro?
CREATE OR REPLACE FUNCTION __security.has_access_tag(oid_ bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM public.ducklake_tag WHERE object_id = oid_ AND key = 'access')
$$;

-- ---------------------------------------------------------------------------
-- Classification helpers (by name; current snapshot)
--   p_schema is a schema path: 'sales', or 'bronze.sales' for a nested schema.
--   (Schema names that themselves contain a dot are not supported here.)
-- ---------------------------------------------------------------------------
-- Not SECURITY DEFINER and not granted to readers: it would reveal the ids of
-- hidden schemas.  The tag_* helpers call it in their definer context.
\if :has_nested_schemas
CREATE OR REPLACE FUNCTION __security.schema_by_path(p_path text)
RETURNS bigint LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    parent bigint := NULL; sid bigint; part text;
BEGIN
    IF coalesce(p_path, '') = '' THEN RAISE EXCEPTION 'empty schema path'; END IF;
    FOREACH part IN ARRAY string_to_array(p_path, '.') LOOP
        BEGIN
            SELECT s.schema_id INTO STRICT sid FROM public.ducklake_schema s
             WHERE s.schema_name = part AND s.end_snapshot IS NULL
               AND s.parent_schema_id IS NOT DISTINCT FROM parent;
        EXCEPTION
            WHEN no_data_found THEN RAISE EXCEPTION 'schema % not found', p_path;
            WHEN too_many_rows THEN RAISE EXCEPTION 'schema path % is ambiguous', p_path;
        END;
        parent := sid;
    END LOOP;
    RETURN sid;
END $$;
\else
CREATE OR REPLACE FUNCTION __security.schema_by_path(p_path text)
RETURNS bigint LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    sid bigint;
BEGIN
    SELECT schema_id INTO STRICT sid FROM public.ducklake_schema
     WHERE schema_name = p_path AND end_snapshot IS NULL;
    RETURN sid;
EXCEPTION
    WHEN no_data_found THEN RAISE EXCEPTION 'schema % not found', p_path;
    WHEN too_many_rows THEN RAISE EXCEPTION 'schema % is ambiguous', p_path;
END $$;
\endif

-- the other way round: 'bronze.sales'
\if :has_nested_schemas
CREATE OR REPLACE FUNCTION __security.schema_path(sid bigint)
RETURNS text LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    WITH RECURSIVE up AS (
        SELECT s.parent_schema_id AS p, s.schema_name::text AS path FROM public.ducklake_schema s
         WHERE s.schema_id = sid AND s.end_snapshot IS NULL
        UNION ALL
        SELECT s.parent_schema_id, s.schema_name || '.' || up.path FROM up
        JOIN public.ducklake_schema s ON s.schema_id = up.p AND s.end_snapshot IS NULL
    ) SELECT path FROM up WHERE p IS NULL
$$;
\else
CREATE OR REPLACE FUNCTION __security.schema_path(sid bigint)
RETURNS text LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT schema_name::text FROM public.ducklake_schema WHERE schema_id = sid AND end_snapshot IS NULL
$$;
\endif

-- The columns of a table with everything inside them; root_id is the top-level
-- column.  name is NULL for the parts of a LIST or MAP ("element", "key", ...),
-- which nobody has chosen.  current_only false: every version there ever was.
CREATE OR REPLACE FUNCTION __security.fields(tid bigint, current_only boolean)
RETURNS TABLE (root_id bigint, root_order bigint, column_id bigint, path text[], name text, type text)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    WITH RECURSIVE f(root_id, root_order, column_id, path, name, type) AS (
        SELECT c.column_id, c.column_order, c.column_id, ARRAY[c.column_name::text], lower(c.column_name), c.column_type::text
          FROM public.ducklake_column c
         WHERE c.table_id = tid AND c.parent_column IS NULL AND (c.end_snapshot IS NULL OR NOT current_only)
        UNION
        SELECT f.root_id, f.root_order, c.column_id, f.path || c.column_name::text,
               CASE WHEN f.type = 'struct' THEN lower(c.column_name) END, c.column_type::text
          FROM f JOIN public.ducklake_column c ON c.table_id = tid AND c.parent_column = f.column_id
           AND (c.end_snapshot IS NULL OR NOT current_only)
    ) SELECT * FROM f
$$;

CREATE OR REPLACE FUNCTION __security.put_tag(oid_ bigint, snap bigint, k text, v text)
RETURNS void LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
    INSERT INTO public.ducklake_tag (object_id, begin_snapshot, end_snapshot, key, value)
    SELECT oid_, snap, NULL, k, v
    WHERE NOT EXISTS (SELECT 1 FROM public.ducklake_tag WHERE object_id = oid_ AND key = k AND value = v)
$$;
CREATE OR REPLACE FUNCTION __security.put_column_tag(tid bigint, cid bigint, snap bigint, k text, v text)
RETURNS void LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
    INSERT INTO public.ducklake_column_tag (table_id, column_id, begin_snapshot, end_snapshot, key, value)
    SELECT tid, cid, snap, NULL, k, v
    WHERE NOT EXISTS (SELECT 1 FROM public.ducklake_column_tag
                      WHERE table_id = tid AND column_id = cid AND key = k AND value = v)
$$;
CREATE OR REPLACE FUNCTION __security.log_tag(a text, o text, c text, k text, v text)
RETURNS void LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
    INSERT INTO __security.tag_log (action, object, column_name, key, value) VALUES (a, o, c, k, v)
$$;
CREATE OR REPLACE FUNCTION __security.check_key(k text)
RETURNS void LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF k = 'review' THEN RAISE EXCEPTION 'the tag key review is set by the triggers only'; END IF;
    IF NOT __security.is_controlled(k) THEN
        RAISE EXCEPTION 'tag key % is not in __security.controlled_keys', k;
    END IF;
END $$;

-- p_object NULL: the schema itself.  Otherwise a table, view or macro.
CREATE OR REPLACE FUNCTION __security.object_by_name(p_schema text, p_object text)
RETURNS bigint LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    sid bigint := __security.schema_by_path(p_schema); oid_ bigint;
BEGIN
    IF p_object IS NULL THEN RETURN sid; END IF;
    SELECT table_id INTO oid_ FROM public.ducklake_table
     WHERE schema_id = sid AND table_name = p_object AND end_snapshot IS NULL;
    IF oid_ IS NULL THEN
        SELECT view_id INTO oid_ FROM public.ducklake_view
         WHERE schema_id = sid AND view_name = p_object AND end_snapshot IS NULL;
    END IF;
    IF oid_ IS NULL THEN
        SELECT macro_id INTO oid_ FROM public.ducklake_macro
         WHERE schema_id = sid AND macro_name = p_object AND end_snapshot IS NULL;
    END IF;
    IF oid_ IS NULL THEN RAISE EXCEPTION 'object %.% not found', p_schema, p_object; END IF;
    RETURN oid_;
END $$;

-- Several values of one key mean AND.  "public" and other values exclude each
-- other: setting the one removes the other.  A decision also replaces a tag that
-- was only set by name.
CREATE OR REPLACE FUNCTION __security.tag_object(p_schema text, p_object text, p_key text, p_value text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    oid_ bigint := __security.object_by_name(p_schema, p_object);
    snap bigint := (SELECT max(snapshot_id) FROM public.ducklake_snapshot);
BEGIN
    PERFORM __security.check_key(p_key);
    IF coalesce(p_value, '') = '' THEN RAISE EXCEPTION 'empty tag value'; END IF;
    DELETE FROM public.ducklake_tag WHERE object_id = oid_ AND key = p_key
       AND ((value = 'public') <> (p_value = 'public')
            OR value IN (SELECT b.value FROM __security.tagged_by_name b WHERE b.table_id = oid_ AND b.column_id = 0 AND b.key = p_key));
    DELETE FROM __security.tagged_by_name WHERE table_id = oid_ AND column_id = 0 AND key = p_key;
    IF p_key = 'access' AND NOT __security.has_access_tag(oid_) THEN
        -- A release covers what waiting() shows.  Columns and fields that are gone
        -- were not shown, but time travel would: they stay hidden.
        PERFORM __security.put_column_tag(oid_, x.column_id, snap, 'review', 'required')
           FROM (SELECT column_id FROM public.ducklake_column WHERE table_id = oid_
                 GROUP BY 1 HAVING bool_and(end_snapshot IS NOT NULL)) x;
    END IF;
    PERFORM __security.put_tag(oid_, snap, p_key, p_value);
    IF p_key = 'access' THEN       -- also covers objects from before a column was protected
        PERFORM __security.tag_columns_by_name(t.table_id, NULL, snap)
           FROM public.ducklake_table t WHERE t.table_id = oid_ AND t.end_snapshot IS NULL;
        PERFORM __security.tag_view_by_name(v.view_id, v.sql, v.begin_snapshot)
           FROM public.ducklake_view v WHERE v.view_id = oid_ AND v.end_snapshot IS NULL;
    END IF;
    PERFORM __security.log_tag('tag', concat_ws('.', p_schema, p_object), NULL, p_key, p_value);
END $$;

-- an "access" tag for every table, view and macro of one schema (not of the
-- schemas below it) that has none yet; returns how many
CREATE OR REPLACE FUNCTION __security.tag_all(p_schema text, p_value text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    sid bigint := __security.schema_by_path(p_schema); r record; n bigint := 0;
BEGIN
    FOR r IN SELECT x.name FROM (
                 SELECT table_id AS id, table_name AS name FROM public.ducklake_table WHERE schema_id = sid AND end_snapshot IS NULL
                 UNION ALL SELECT view_id, view_name FROM public.ducklake_view WHERE schema_id = sid AND end_snapshot IS NULL
                 UNION ALL SELECT macro_id, macro_name FROM public.ducklake_macro WHERE schema_id = sid AND end_snapshot IS NULL) x
             WHERE NOT __security.has_access_tag(x.id) LOOP
        PERFORM __security.tag_object(p_schema, r.name, 'access', p_value);
        n := n + 1;
    END LOOP;
    RETURN n;
END $$;

-- Any decision about a column also ends its "review".  Protecting a column
-- protects its name: the same columns and views that would get the tag if they
-- were created now get it at once, released or not.
CREATE OR REPLACE FUNCTION __security.tag_column(p_schema text, p_table text, p_column text,
                                                p_key text, p_value text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    tid bigint; cid bigint; snap bigint := (SELECT max(snapshot_id) FROM public.ducklake_snapshot);
BEGIN
    PERFORM __security.check_key(p_key);
    IF coalesce(p_value, '') = '' THEN RAISE EXCEPTION 'empty tag value'; END IF;
    SELECT t.table_id, c.column_id INTO tid, cid
      FROM public.ducklake_table t
      JOIN public.ducklake_column c ON c.table_id = t.table_id AND c.end_snapshot IS NULL
     WHERE t.schema_id = __security.schema_by_path(p_schema) AND t.end_snapshot IS NULL
       AND t.table_name = p_table AND c.column_name = p_column AND c.parent_column IS NULL;
    IF cid IS NULL THEN RAISE EXCEPTION 'column %.%.% not found', p_schema, p_table, p_column; END IF;
    DELETE FROM public.ducklake_column_tag WHERE table_id = tid AND column_id = cid
       AND (key = 'review' OR (key = p_key AND ((value = 'public') <> (p_value = 'public')
            OR value IN (SELECT b.value FROM __security.tagged_by_name b
                          WHERE b.table_id = tid AND b.column_id = cid AND b.key = p_key))));
    DELETE FROM __security.tagged_by_name WHERE table_id = tid AND column_id = cid AND key = p_key;
    PERFORM __security.put_column_tag(tid, cid, snap, p_key, p_value);
    PERFORM __security.log_tag('tag', p_schema || '.' || p_table, p_column, p_key, p_value);
    IF p_value <> 'public' THEN
        PERFORM __security.tag_columns_by_name(x.table_id, x.root_id, snap)
           FROM (SELECT DISTINCT t.table_id, f.root_id FROM public.ducklake_table t, LATERAL __security.fields(t.table_id, true) f
                  WHERE t.end_snapshot IS NULL AND t.table_id <> tid AND f.name = lower(p_column)
                    AND EXISTS (SELECT 1 FROM public.ducklake_column c WHERE c.table_id = t.table_id
                                   AND c.end_snapshot IS NULL AND lower(c.column_name) = lower(p_column))) x;
        PERFORM __security.tag_view_by_name(v.view_id, v.sql, snap)
           FROM public.ducklake_view v WHERE v.end_snapshot IS NULL AND strpos(lower(v.sql), lower(p_column)) > 0;
    END IF;
END $$;

-- all waiting columns of a table are harmless (those that waiting() shows; what
-- has been dropped meanwhile stays hidden)
CREATE OR REPLACE FUNCTION __security.accept_columns(p_schema text, p_table text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    tid bigint := __security.object_by_name(p_schema, p_table); n bigint;
BEGIN
    PERFORM __security.log_tag('accept', p_schema || '.' || p_table, c.column_name, NULL, NULL)
       FROM public.ducklake_column_tag g JOIN public.ducklake_column c USING (table_id, column_id)
      WHERE g.table_id = tid AND g.key = 'review' AND c.end_snapshot IS NULL;
    DELETE FROM public.ducklake_column_tag g WHERE g.table_id = tid AND g.key = 'review'
       AND EXISTS (SELECT 1 FROM public.ducklake_column c
                    WHERE c.table_id = tid AND c.column_id = g.column_id AND c.end_snapshot IS NULL);
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n;
END $$;

-- take back one key of one object (or schema) or column
CREATE OR REPLACE FUNCTION __security.untag_object(p_schema text, p_object text, p_key text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    n bigint;
BEGIN
    PERFORM __security.check_key(p_key);
    DELETE FROM public.ducklake_tag WHERE object_id = __security.object_by_name(p_schema, p_object) AND key = p_key;
    GET DIAGNOSTICS n = ROW_COUNT;
    PERFORM __security.log_tag('untag', concat_ws('.', p_schema, p_object), NULL, p_key, NULL);
    RETURN n;
END $$;
CREATE OR REPLACE FUNCTION __security.untag_column(p_schema text, p_table text, p_column text, p_key text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    tid bigint := __security.object_by_name(p_schema, p_table); n bigint;
BEGIN
    PERFORM __security.check_key(p_key);
    DELETE FROM public.ducklake_column_tag g USING public.ducklake_column c
     WHERE g.table_id = tid AND g.key = p_key AND c.table_id = tid AND c.column_id = g.column_id
       AND c.column_name = p_column AND c.end_snapshot IS NULL AND c.parent_column IS NULL;
    GET DIAGNOSTICS n = ROW_COUNT;
    PERFORM __security.log_tag('untag', p_schema || '.' || p_table, p_column, p_key, NULL);
    RETURN n;
END $$;

-- what nobody but writers and owner can see until somebody decides
CREATE OR REPLACE FUNCTION __security.waiting()
RETURNS TABLE (kind text, name text, content text) LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT 'table', __security.schema_path(t.schema_id) || '.' || t.table_name,
           (SELECT string_agg(array_to_string(f.path, '.'), ', ' ORDER BY f.root_order, f.path)
              FROM __security.fields(t.table_id, true) f WHERE f.name IS NOT NULL)
      FROM public.ducklake_table t WHERE t.end_snapshot IS NULL AND NOT __security.has_access_tag(t.table_id)
    UNION ALL
    SELECT 'view', __security.schema_path(v.schema_id) || '.' || v.view_name, v.sql
      FROM public.ducklake_view v WHERE v.end_snapshot IS NULL AND NOT __security.has_access_tag(v.view_id)
    UNION ALL
    SELECT 'macro', __security.schema_path(m.schema_id) || '.' || m.macro_name,
           (SELECT string_agg(i.sql, ' | ') FROM public.ducklake_macro_impl i WHERE i.macro_id = m.macro_id)
      FROM public.ducklake_macro m WHERE m.end_snapshot IS NULL AND NOT __security.has_access_tag(m.macro_id)
    UNION ALL
    SELECT 'column', __security.schema_path(t.schema_id) || '.' || t.table_name || '.' || c.column_name,
           c.column_type || coalesce(': ' || (SELECT string_agg(array_to_string(f.path[2:], '.'), ', ' ORDER BY f.path)
              FROM __security.fields(t.table_id, true) f WHERE f.root_id = c.column_id AND f.name IS NOT NULL AND cardinality(f.path) > 1), '')
      FROM public.ducklake_column_tag g JOIN public.ducklake_column c USING (table_id, column_id)
      JOIN public.ducklake_table t USING (table_id)
     WHERE g.key = 'review' AND c.end_snapshot IS NULL AND t.end_snapshot IS NULL
    ORDER BY 1, 2
$$;

-- spec >= 1.1.  The column name is not checked: a view's columns exist only
-- once DuckDB binds its SQL.  Any ungranted controlled tag hides the view.
CREATE OR REPLACE FUNCTION __security.tag_view_column(p_schema text, p_view text, p_column text,
                                                     p_key text, p_value text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    vid bigint;
BEGIN
    IF to_regclass('public.ducklake_view_column_tag') IS NULL THEN
        RAISE EXCEPTION 'view column tags need DuckLake spec 1.1 (no ducklake_view_column_tag)';
    END IF;
    PERFORM __security.check_key(p_key);
    IF coalesce(p_value, '') = '' THEN RAISE EXCEPTION 'empty tag value'; END IF;
    SELECT v.view_id INTO vid
      FROM public.ducklake_view v
     WHERE v.schema_id = __security.schema_by_path(p_schema) AND v.end_snapshot IS NULL
       AND v.view_name = p_view;
    IF vid IS NULL THEN RAISE EXCEPTION 'view %.% not found', p_schema, p_view; END IF;
    DELETE FROM public.ducklake_view_column_tag WHERE view_id = vid AND column_name = p_column
       AND key = p_key AND (value = 'public') <> (p_value = 'public');
    INSERT INTO public.ducklake_view_column_tag (view_id, column_name, begin_snapshot, end_snapshot, key, value)
    SELECT vid, p_column, (SELECT max(snapshot_id) FROM public.ducklake_snapshot), NULL, p_key, p_value
    WHERE NOT EXISTS (SELECT 1 FROM public.ducklake_view_column_tag
                      WHERE view_id = vid AND column_name = p_column AND key = p_key AND value = p_value
                        AND end_snapshot IS NULL);
    PERFORM __security.log_tag('tag', p_schema || '.' || p_view, p_column, p_key, p_value);
END $$;

CREATE OR REPLACE FUNCTION __security.untag(p_key text, p_value text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    total bigint; n bigint;
BEGIN
    IF p_key = 'review' THEN      -- would open every waiting column of the catalog
        RAISE EXCEPTION 'review ends with accept_columns() or tag_column(), table by table';
    END IF;
    DELETE FROM public.ducklake_tag WHERE key = p_key AND value = p_value;
    GET DIAGNOSTICS total = ROW_COUNT;
    DELETE FROM public.ducklake_column_tag WHERE key = p_key AND value = p_value;
    GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    IF to_regclass('public.ducklake_view_column_tag') IS NOT NULL THEN
        EXECUTE 'DELETE FROM public.ducklake_view_column_tag WHERE key = $1 AND value = $2'
          USING p_key, p_value;
        GET DIAGNOSTICS n = ROW_COUNT; total := total + n;
    END IF;
    PERFORM __security.log_tag('untag everywhere', NULL, NULL, p_key, p_value);
    RETURN total;
END $$;

-- ---------------------------------------------------------------------------
-- Inheritance.  Constraint triggers, deferred to the commit: only then the
-- replaced object has ended and all columns of the new one are there.
-- ---------------------------------------------------------------------------
-- Names of protected columns.  A STRUCT that is protected only because of a field
-- inside does not make its own name a protected one.
CREATE OR REPLACE VIEW __security.protected_names AS
    SELECT DISTINCT lower(c.column_name) AS name, t.key, t.value
    FROM public.ducklake_column_tag t
    JOIN __security.controlled_keys USING (key)
    JOIN public.ducklake_column c USING (table_id, column_id)
    WHERE t.key <> 'review' AND t.value <> 'public'
      AND NOT (c.column_type IN ('struct', 'list', 'map')
               AND EXISTS (SELECT 1 FROM __security.tagged_by_name b
                            WHERE b.table_id = t.table_id AND b.column_id = t.column_id AND b.key = t.key AND b.value = t.value));
REVOKE ALL ON __security.protected_names FROM PUBLIC;

-- The text names a protected column: the whole view gets its tags, unless
-- somebody has already decided on that key for this view.
CREATE OR REPLACE FUNCTION __security.tag_view_by_name(vid bigint, body text, snap bigint)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    p record;
BEGIN
    FOR p IN SELECT DISTINCT n.key, n.value FROM __security.protected_names n
              WHERE lower(body) ~ ('(^|[^[:alnum:]_])' || regexp_replace(n.name, '([^[:alnum:]_])', '\\\1', 'g') || '([^[:alnum:]_]|$)')
                AND NOT EXISTS (SELECT 1 FROM public.ducklake_tag t WHERE t.object_id = vid AND t.key = n.key
                                   AND (t.value = n.value OR (vid, 0, t.key, t.value) NOT IN (
                                        SELECT b.table_id, b.column_id, b.key, b.value FROM __security.tagged_by_name b))) LOOP
        PERFORM __security.put_tag(vid, snap, p.key, p.value);
        INSERT INTO __security.tagged_by_name VALUES (vid, 0, p.key, p.value) ON CONFLICT DO NOTHING;
        PERFORM __security.log_tag('by name', (SELECT __security.schema_path(v.schema_id) || '.' || v.view_name FROM public.ducklake_view v
                                                WHERE v.view_id = vid AND v.end_snapshot IS NULL), NULL, p.key, p.value);
    END LOOP;
END $$;

-- the table or view that had this name before
CREATE OR REPLACE FUNCTION __security.predecessor(sid bigint, nm text, self bigint, snap bigint)
RETURNS bigint LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT id FROM (
        SELECT table_id AS id, end_snapshot AS e FROM public.ducklake_table WHERE schema_id = sid AND lower(table_name) = lower(nm)
        UNION ALL
        SELECT view_id, end_snapshot FROM public.ducklake_view WHERE schema_id = sid AND lower(view_name) = lower(nm)) x
    WHERE id <> self AND e <= snap ORDER BY e DESC, id DESC LIMIT 1
$$;
CREATE OR REPLACE FUNCTION __security.inherit_tags(oid_ bigint, prev bigint, snap bigint, with_access boolean)
RETURNS void LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
    INSERT INTO __security.tagged_by_name
    SELECT oid_, 0, b.key, b.value FROM __security.tagged_by_name b
     WHERE b.table_id = prev AND b.column_id = 0
       AND NOT EXISTS (SELECT 1 FROM public.ducklake_tag t WHERE t.object_id = oid_ AND t.key = b.key AND t.value = b.value)
    ON CONFLICT DO NOTHING;
    SELECT __security.put_tag(oid_, snap, g.key, g.value)
    FROM (SELECT DISTINCT t.key, t.value FROM public.ducklake_tag t JOIN __security.controlled_keys USING (key)
          WHERE t.object_id = prev AND (with_access OR (t.key <> 'access' AND t.value <> 'public'))) g
$$;

-- Columns of a table that have the name of a protected column, or a STRUCT field
-- with such a name inside, get its tags, unless somebody has already decided on
-- that key.  A name that is protected with several values gets all of them.
-- cid NULL: all columns.
CREATE OR REPLACE FUNCTION __security.tag_columns_by_name(tid bigint, cid bigint, snap bigint)
RETURNS void LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
    WITH found AS MATERIALIZED (
        SELECT DISTINCT f.root_id AS column_id, p.key, p.value
          FROM __security.fields(tid, true) f JOIN __security.protected_names p ON p.name = f.name
         WHERE (cid IS NULL OR f.root_id = cid)
           AND NOT EXISTS (SELECT 1 FROM public.ducklake_column_tag g
                            WHERE g.table_id = tid AND g.column_id = f.root_id AND g.key = p.key
                              AND (g.value = p.value OR (tid, g.column_id, g.key, g.value) NOT IN (
                                   SELECT b.table_id, b.column_id, b.key, b.value FROM __security.tagged_by_name b)))),
    noted AS (INSERT INTO __security.tagged_by_name SELECT tid, column_id, key, value FROM found ON CONFLICT DO NOTHING),
    logged AS (INSERT INTO __security.tag_log (action, object, column_name, key, value)
               SELECT 'by name', __security.schema_path(t.schema_id) || '.' || t.table_name, c.column_name, found.key, found.value
                 FROM found JOIN public.ducklake_table t ON t.table_id = tid AND t.end_snapshot IS NULL
                 JOIN public.ducklake_column c ON c.table_id = tid AND c.column_id = found.column_id AND c.end_snapshot IS NULL)
    INSERT INTO public.ducklake_column_tag (table_id, column_id, begin_snapshot, end_snapshot, key, value)
    SELECT tid, column_id, snap, NULL, key, value FROM found
$$;

CREATE OR REPLACE FUNCTION __security.on_new_table() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    prev bigint := __security.predecessor(NEW.schema_id, NEW.table_name, NEW.table_id, NEW.begin_snapshot);
    keep boolean;
BEGIN
    IF prev IS NULL THEN      -- a new name: no access tag, so it waits
        IF NOT EXISTS (SELECT 1 FROM public.ducklake_table t WHERE t.table_id = NEW.table_id AND t.begin_snapshot < NEW.begin_snapshot) THEN
            PERFORM __security.tag_columns_by_name(NEW.table_id, NULL, NEW.begin_snapshot);
        END IF;
        RETURN NULL;
    END IF;
    -- The decision about the old table holds for this one if the old one was a
    -- table and every protected column still has its name.  Otherwise nobody can
    -- tell where the protected values went.
    keep := EXISTS (SELECT 1 FROM public.ducklake_table WHERE table_id = prev)
        AND __security.has_access_tag(prev)
        AND NOT EXISTS (
            SELECT 1 FROM public.ducklake_column_tag t JOIN __security.controlled_keys USING (key)
            JOIN public.ducklake_column c USING (table_id, column_id)
            WHERE t.table_id = prev AND t.key <> 'review' AND t.value <> 'public' AND c.parent_column IS NULL
              -- dropped with ALTER TABLE before: that was on purpose
              AND c.end_snapshot IS NOT DISTINCT FROM (SELECT max(end_snapshot) FROM public.ducklake_table WHERE table_id = prev)
              AND NOT EXISTS (SELECT 1 FROM public.ducklake_column n
                              WHERE n.table_id = NEW.table_id AND n.end_snapshot IS NULL AND n.parent_column IS NULL
                                AND lower(n.column_name) = lower(c.column_name)));
    PERFORM __security.inherit_tags(NEW.table_id, prev, NEW.begin_snapshot, keep);
    -- a decision "public" for a column of the old table beats a tag set by name
    DELETE FROM public.ducklake_column_tag g USING __security.tagged_by_name b, public.ducklake_column n, public.ducklake_column c, public.ducklake_column_tag o
     WHERE g.table_id = NEW.table_id AND b.table_id = g.table_id AND b.column_id = g.column_id AND b.key = g.key AND b.value = g.value
       AND n.table_id = g.table_id AND n.column_id = g.column_id AND n.end_snapshot IS NULL
       AND c.table_id = prev AND c.parent_column IS NULL AND lower(c.column_name) = lower(n.column_name)
       AND o.table_id = prev AND o.column_id = c.column_id AND o.key = g.key AND o.value = 'public';
    INSERT INTO __security.tagged_by_name      -- what was set by name stays marked as such
    SELECT NEW.table_id, n.column_id, b.key, b.value
      FROM __security.tagged_by_name b
      JOIN public.ducklake_column c ON c.table_id = prev AND c.column_id = b.column_id AND c.parent_column IS NULL
      JOIN public.ducklake_column n ON n.table_id = NEW.table_id AND n.end_snapshot IS NULL AND n.parent_column IS NULL
                                   AND lower(n.column_name) = lower(c.column_name)
     WHERE b.table_id = prev
       AND NOT EXISTS (SELECT 1 FROM public.ducklake_column_tag g WHERE g.table_id = NEW.table_id
                          AND g.column_id = n.column_id AND g.key = b.key AND g.value = b.value)
    ON CONFLICT DO NOTHING;
    PERFORM __security.put_column_tag(NEW.table_id, x.column_id, NEW.begin_snapshot, x.key, x.value)
       FROM (SELECT DISTINCT n.column_id, t.key, t.value
             FROM public.ducklake_column_tag t JOIN __security.controlled_keys USING (key)
             JOIN public.ducklake_column c USING (table_id, column_id)
             JOIN public.ducklake_column n ON n.table_id = NEW.table_id AND n.end_snapshot IS NULL AND n.parent_column IS NULL
                                          AND lower(n.column_name) = lower(c.column_name)
             WHERE t.table_id = prev AND c.parent_column IS NULL AND t.key <> 'review') x;
    PERFORM __security.tag_columns_by_name(NEW.table_id, NULL, NEW.begin_snapshot);
    IF keep THEN      -- columns or STRUCT fields the old table did not have, or that nobody had decided on yet
        PERFORM __security.put_column_tag(NEW.table_id, x.root_id, NEW.begin_snapshot, 'review', 'required')
           FROM (SELECT DISTINCT n.root_id FROM __security.fields(NEW.table_id, true) n
                  WHERE NOT EXISTS (SELECT 1 FROM __security.fields(prev, false) c
                            WHERE lower(c.path::text) = lower(n.path::text) AND c.type = n.type
                              AND NOT EXISTS (SELECT 1 FROM public.ducklake_column_tag t
                                              WHERE t.table_id = prev AND t.column_id IN (c.root_id, c.column_id) AND t.key = 'review'))) x;
    END IF;
    RETURN NULL;
END $$;

-- ALTER TABLE ... ADD COLUMN, also of a field inside a STRUCT: then the whole
-- column waits.  The columns of a new table are done by on_new_table().
CREATE OR REPLACE FUNCTION __security.on_new_column() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    root bigint;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.ducklake_table WHERE table_id = NEW.table_id AND begin_snapshot < NEW.begin_snapshot)
       OR EXISTS (SELECT 1 FROM public.ducklake_column c WHERE c.table_id = NEW.table_id AND c.column_id = NEW.column_id
                                                           AND c.begin_snapshot < NEW.begin_snapshot) THEN
        RETURN NULL;       -- new table, or renamed / retyped: same id, the tags stay
    END IF;
    root := NEW.column_id;
    IF NEW.parent_column IS NOT NULL THEN
        SELECT f.root_id INTO root FROM __security.fields(NEW.table_id, true) f WHERE f.column_id = NEW.column_id LIMIT 1;
        IF root IS NULL THEN RETURN NULL; END IF;        -- added and dropped in one transaction
    END IF;
    PERFORM __security.tag_columns_by_name(NEW.table_id, root, NEW.begin_snapshot);
    IF __security.has_access_tag(NEW.table_id) THEN      -- somebody has decided on the table without this column
        PERFORM __security.put_column_tag(NEW.table_id, root, NEW.begin_snapshot, 'review', 'required');
    END IF;
    RETURN NULL;
END $$;

-- A decision about a view holds for exactly this SQL text.
CREATE OR REPLACE FUNCTION __security.on_new_view() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    prev bigint; same boolean; vct boolean := to_regclass('public.ducklake_view_column_tag') IS NOT NULL;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        same := OLD.sql IS NOT DISTINCT FROM NEW.sql;
    ELSIF EXISTS (SELECT 1 FROM public.ducklake_view v WHERE v.view_id = NEW.view_id AND v.begin_snapshot < NEW.begin_snapshot) THEN
        SELECT v.sql = NEW.sql INTO same FROM public.ducklake_view v          -- renamed: same id
         WHERE v.view_id = NEW.view_id AND v.begin_snapshot < NEW.begin_snapshot ORDER BY v.begin_snapshot DESC LIMIT 1;
    ELSE
        prev := __security.predecessor(NEW.schema_id, NEW.view_name, NEW.view_id, NEW.begin_snapshot);
        same := EXISTS (SELECT 1 FROM public.ducklake_view v WHERE v.view_id = prev AND v.sql = NEW.sql);
        IF prev IS NOT NULL THEN
            PERFORM __security.inherit_tags(NEW.view_id, prev, NEW.begin_snapshot, same);
            IF vct THEN
                EXECUTE 'INSERT INTO public.ducklake_view_column_tag (view_id, column_name, begin_snapshot, end_snapshot, key, value)
                         SELECT DISTINCT $1, t.column_name, $2, NULL::bigint, t.key, t.value FROM public.ducklake_view_column_tag t
                         JOIN __security.controlled_keys USING (key) WHERE t.view_id = $3'
                  USING NEW.view_id, NEW.begin_snapshot, prev;
            END IF;
        END IF;
    END IF;
    IF NOT coalesce(same, false) THEN
        DELETE FROM public.ducklake_tag WHERE object_id = NEW.view_id AND key = 'access';
        -- the text names a protected column: the whole view gets its tags
        PERFORM __security.tag_view_by_name(NEW.view_id, NEW.sql, NEW.begin_snapshot);
    END IF;
    RETURN NULL;
END $$;

-- a schema that is dropped and created again
CREATE OR REPLACE FUNCTION __security.on_new_schema() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    prev bigint;
BEGIN
    SELECT s.schema_id INTO prev FROM public.ducklake_schema s
     WHERE lower(s.schema_name) = lower(NEW.schema_name) AND s.schema_id <> NEW.schema_id AND s.end_snapshot <= NEW.begin_snapshot
       AND (to_jsonb(s) ->> 'parent_schema_id') IS NOT DISTINCT FROM (to_jsonb(NEW) ->> 'parent_schema_id')
     ORDER BY s.end_snapshot DESC, s.schema_id DESC LIMIT 1;
    IF prev IS NOT NULL THEN PERFORM __security.inherit_tags(NEW.schema_id, prev, NEW.begin_snapshot, true); END IF;
    RETURN NULL;
END $$;

-- Only the functions __security_admin owns: on a re-run, apply_policy() and
-- on_ddl() (owned by the superuser, see below) already exist in the schema,
-- and REVOKE ... ON ALL FUNCTIONS would fail with "permission denied".
DO $$
DECLARE f regprocedure;
BEGIN
    FOR f IN SELECT p.oid::regprocedure FROM pg_proc p
             WHERE p.pronamespace = '__security'::regnamespace
               AND p.proowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I, %I', f,
                       __security.reader_role(), __security.catalog_owner());
    END LOOP;
END $$;
REVOKE EXECUTE ON FUNCTION __security.tag_object(text,text,text,text),
                           __security.tag_column(text,text,text,text,text),
                           __security.tag_view_column(text,text,text,text,text),
                           __security.schema_by_path(text), __security.schema_path(bigint),
                           __security.object_by_name(text,text),
                           __security.tag_all(text,text), __security.accept_columns(text,text),
                           __security.untag_object(text,text,text), __security.untag_column(text,text,text,text),
                           __security.waiting(),
                           __security.untag(text,text) FROM :"reader_role";
REVOKE EXECUTE ON FUNCTION __security.put_tag(bigint,bigint,text,text), __security.put_column_tag(bigint,bigint,bigint,text,text),
                           __security.log_tag(text,text,text,text,text), __security.check_key(text), __security.fields(bigint,boolean),
                           __security.predecessor(bigint,text,bigint,bigint), __security.inherit_tags(bigint,bigint,bigint,boolean),
                           __security.tag_view_by_name(bigint,text,bigint), __security.tag_columns_by_name(bigint,bigint,bigint),
                           __security.on_new_table(), __security.on_new_column(), __security.on_new_view(),
                           __security.on_new_schema() FROM :"reader_role", :"catalog_owner";
GRANT EXECUTE ON FUNCTION __security.tag_object(text,text,text,text), __security.tag_all(text,text),
                          __security.tag_column(text,text,text,text,text), __security.accept_columns(text,text),
                          __security.tag_view_column(text,text,text,text,text),
                          __security.untag_object(text,text,text), __security.untag_column(text,text,text,text),
                          __security.untag(text,text), __security.waiting() TO :"security_role";
GRANT EXECUTE ON FUNCTION __security.is_controlled(text) TO :"writer_role";
RESET ROLE;

-- ---------------------------------------------------------------------------
-- No data inlining, for the whole catalog.  Inlined rows are plain rows in
-- PostgreSQL: RLS cannot hide a single column of them, and ENCRYPTED does not
-- cover them.  So every row goes to Parquet.  The persisted option wins over
-- each client's ATTACH option and setting; the trigger refuses writers that
-- still have an old setting or a WITH (data_inlining_row_limit = n) table.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION __security.refuse_inlining()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'data inlining is not allowed in this DuckLake catalog (%)', TG_TABLE_NAME
        USING HINT = 'Set data_inlining_row_limit to 0 for this table, or re-attach the catalog.';
END $$;
REVOKE ALL ON FUNCTION __security.refuse_inlining() FROM PUBLIC;

DO $$
DECLARE r record; filled boolean;
BEGIN
    FOR r IN SELECT c.oid::regclass AS tbl FROM pg_class c
             WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r'
               AND c.relname ~ '^ducklake_inlined_(data|delete)_\d'
    LOOP
        EXECUTE format('SELECT EXISTS (SELECT 1 FROM %s)', r.tbl) INTO filled;
        IF filled THEN
            RAISE EXCEPTION '% still holds inlined data', r.tbl
                USING HINT = 'Run CALL ducklake_flush_inlined_data(''<catalog>'') in DuckDB, then this script again.';
        END IF;
    END LOOP;
    UPDATE public.ducklake_metadata SET value = '0' WHERE key = 'data_inlining_row_limit' AND value <> '0';
    IF NOT EXISTS (SELECT 1 FROM public.ducklake_metadata
                   WHERE key = 'data_inlining_row_limit' AND scope IS NULL) THEN
        INSERT INTO public.ducklake_metadata (key, value) VALUES ('data_inlining_row_limit', '0');
    END IF;
END $$;

-- ---------------------------------------------------------------------------
-- Policies on every DuckLake catalog table (owned by the superuser)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION __security.apply_policy(tbl regclass)
RETURNS void LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp AS $fn$
DECLARE
    rel    text := (SELECT relname FROM pg_class WHERE oid = tbl);
    cols   text[] := (SELECT array_agg(attname::text) FROM pg_attribute
                      WHERE attrelid = tbl AND attnum > 0 AND NOT attisdropped);
    reader name := __security.reader_role();
    owner_ name := __security.catalog_owner();
    writer name := __security.writer_role();
    is_tag boolean := rel IN ('ducklake_tag', 'ducklake_column_tag', 'ducklake_view_column_tag');
    in_schemas text := 'schema_id IN (SELECT __security.visible_schemas())';
    in_tables  text := 'table_id IN (SELECT __security.visible_tables())';
    in_columns text := '(table_id, column_id) NOT IN (SELECT h.table_id, h.column_id FROM __security.hidden_columns() h)';
    no_key     text := 'NOT __security.is_controlled(key)';
    pred   text;
BEGIN
    pred := CASE
        WHEN rel = 'ducklake_schema'           THEN in_schemas
        WHEN rel = 'ducklake_view'             THEN 'view_id IN (SELECT __security.visible_views())'
        WHEN rel = 'ducklake_tag'              THEN no_key || ' AND object_id IN (SELECT __security.visible_objects())'
        WHEN rel = 'ducklake_column_tag'       THEN no_key || ' AND ' || in_tables || ' AND ' || in_columns
        WHEN rel = 'ducklake_view_column_tag'  THEN no_key || ' AND view_id IN (SELECT __security.visible_views())'
        WHEN rel = 'ducklake_metadata'         THEN 'scope_id IS NULL OR scope_id IN (SELECT __security.visible_objects())'
        WHEN rel IN ('ducklake_macro', 'ducklake_macro_impl', 'ducklake_macro_parameters')
                                               THEN 'macro_id IN (SELECT __security.visible_macros())'
        -- free-text change log names every table ever created
        WHEN rel = 'ducklake_snapshot_changes' THEN 'false'
        -- actual row data: only if every column of the table is visible
        WHEN rel ~ '^ducklake_inlined_data_\d+_\d+$'
             THEN format('(SELECT %1$s IN (SELECT __security.visible_tables()) AND %1$s NOT IN (SELECT h.table_id FROM __security.hidden_columns() h))',
                         (regexp_match(rel, '^ducklake_inlined_data_(\d+)_\d+$'))[1])
        -- values of a hidden column, file by file.  Not simply 'false': DuckLake
        -- looks up bucket() values here to skip files, and a value that is missing
        -- for a visible column would silently drop rows from the result.
        WHEN rel = 'ducklake_file_partition_value'
             THEN in_tables || ' AND (table_id NOT IN (SELECT h.table_id FROM __security.hidden_columns() h)'
                            || ' OR (data_file_id, partition_key_index) IN (SELECT v.data_file_id, v.partition_key_index FROM __security.visible_partition_values() v))'
        WHEN cols @> ARRAY['table_id','column_id'] THEN in_tables || ' AND ' || in_columns
        WHEN cols @> ARRAY['table_id']             THEN in_tables
        WHEN rel IN ('ducklake_snapshot', 'ducklake_name_mapping') THEN 'true'
        -- paths of hidden tables; readers do not need it
        WHEN rel = 'ducklake_files_scheduled_for_deletion' THEN 'false'
        -- inlined deletions of files from before inlining was forbidden
        WHEN rel ~ '^ducklake_inlined_delete_\d+$'
             THEN format('(SELECT %s IN (SELECT __security.visible_tables()))', substring(rel FROM '\d+$'))
        -- a catalog table a future DuckLake version adds: no access at all
        -- until reviewed.  Hiding its rows is not safe: a hidden deletion
        -- brings the deleted rows back.  "permission denied" stops the reader.
        ELSE NULL
    END;

    EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('DROP POLICY IF EXISTS ducklake_read ON %s', tbl);

    -- writers change rows, but never see or touch classification tags
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %s TO %I', tbl, writer);
    EXECUTE format('DROP POLICY IF EXISTS ducklake_writer ON %s', tbl);
    EXECUTE format('CREATE POLICY ducklake_writer ON %1$s FOR ALL TO %2$I USING (%3$s) WITH CHECK (%3$s)', tbl, writer,
                   CASE WHEN is_tag THEN 'NOT __security.is_controlled(key)' ELSE 'true' END);

    IF rel ~ '^ducklake_inlined_(data|delete)_\d' THEN
        EXECUTE format('CREATE OR REPLACE TRIGGER ducklake_no_inlining BEFORE INSERT ON %s '
                       'FOR EACH ROW EXECUTE FUNCTION __security.refuse_inlining()', tbl);
    END IF;

    IF pred IS NULL THEN
        EXECUTE format('REVOKE ALL ON %s FROM %I', tbl, reader);
        RAISE WARNING 'catalog table % is not known to this script: readers are locked out until it is reviewed', rel;
        RETURN;
    END IF;
    EXECUTE format('CREATE POLICY ducklake_read ON %s FOR SELECT TO %I USING (%s)', tbl, reader, pred);
    EXECUTE format('GRANT SELECT ON %s TO %I', tbl, reader);

    IF is_tag THEN
        -- the owner's DuckDB sessions must not see classification tags either
        EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('DROP POLICY IF EXISTS ducklake_owner ON %s', tbl);
        EXECUTE format('CREATE POLICY ducklake_owner ON %s FOR ALL TO %I '
                       'USING (NOT __security.is_controlled(key)) '
                       'WITH CHECK (NOT __security.is_controlled(key))', tbl, owner_);
    END IF;
END
$fn$;
REVOKE ALL ON FUNCTION __security.apply_policy(regclass) FROM PUBLIC;

SELECT count(__security.apply_policy(c.oid)) AS tables_secured
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname LIKE 'ducklake\_%';

-- ---------------------------------------------------------------------------
-- DuckDB creates ducklake_inlined_data_<table>_<version> (and possibly other
-- catalog tables after upgrades) on the fly: secure them on creation.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION __security.on_ddl()
RETURNS event_trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $fn$
DECLARE r record;
BEGIN
    FOR r IN SELECT objid FROM pg_event_trigger_ddl_commands()
             WHERE command_tag = 'CREATE TABLE' AND schema_name = 'public'
    LOOP
        IF (SELECT relname FROM pg_class WHERE oid = r.objid) LIKE 'ducklake\_%' THEN
            PERFORM __security.apply_policy(r.objid::regclass);
        END IF;
    END LOOP;
END
$fn$;
REVOKE ALL ON FUNCTION __security.on_ddl() FROM PUBLIC;

DROP EVENT TRIGGER IF EXISTS ducklake_rls_new_tables;
CREATE EVENT TRIGGER ducklake_rls_new_tables ON ddl_command_end
    WHEN TAG IN ('CREATE TABLE') EXECUTE FUNCTION __security.on_ddl();

-- per-row predicates of earlier versions, no longer used by any policy
DROP FUNCTION IF EXISTS __security.any_object_visible(bigint), __security.table_fully_visible(bigint),
    __security.table_visible(bigint), __security.view_visible(bigint), __security.view_columns_visible(bigint),
    __security.column_visible(bigint, bigint), __security.schema_visible(bigint), __security.object_visible(bigint),
    __security.tag_granted(text, text);

-- DuckLake creates its catalog without these
CREATE INDEX IF NOT EXISTS ducklake_rls_table      ON public.ducklake_table (table_id);
CREATE INDEX IF NOT EXISTS ducklake_rls_column     ON public.ducklake_column (table_id, column_id);
CREATE INDEX IF NOT EXISTS ducklake_rls_tag        ON public.ducklake_tag (object_id);
CREATE INDEX IF NOT EXISTS ducklake_rls_column_tag ON public.ducklake_column_tag (table_id, column_id);

-- ---------------------------------------------------------------------------
-- Inheritance: the triggers
-- ---------------------------------------------------------------------------
DROP TRIGGER IF EXISTS ducklake_new_schema ON public.ducklake_schema;
DROP TRIGGER IF EXISTS ducklake_new_table  ON public.ducklake_table;
DROP TRIGGER IF EXISTS ducklake_new_column ON public.ducklake_column;
DROP TRIGGER IF EXISTS ducklake_new_view   ON public.ducklake_view;
CREATE CONSTRAINT TRIGGER ducklake_new_schema AFTER INSERT ON public.ducklake_schema
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION __security.on_new_schema();
CREATE CONSTRAINT TRIGGER ducklake_new_table AFTER INSERT ON public.ducklake_table
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION __security.on_new_table();
CREATE CONSTRAINT TRIGGER ducklake_new_column AFTER INSERT ON public.ducklake_column
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION __security.on_new_column();
CREATE CONSTRAINT TRIGGER ducklake_new_view AFTER INSERT OR UPDATE OF sql ON public.ducklake_view
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION __security.on_new_view();

COMMIT;

\echo 'Hidden from every reader until they get an access tag (__security.waiting()):'
SELECT kind, count(*) FROM __security.waiting() GROUP BY 1 ORDER BY 1;
