-- P0-1 (2026-12-11): least-privilege LOGIN roles for the API and the worker.
--
-- Before: the API and worker log in as the cluster superuser (SUPERUSER, BYPASSRLS, owner of every table) and
-- rely on `SET LOCAL ROLE` for row-level security; any injected `RESET ROLE` / `SET ROLE` escapes RLS.
-- After:  each process logs in as a dedicated role that is NOT superuser, has NO BYPASSRLS, owns nothing and
--         can only become its existing NOLOGIN privilege role:
--             vapt360_api_login     -> member of vapt360_app      (INHERIT, SET)
--             vapt360_worker_login  -> member of vapt360_worker   (INHERIT, SET)
--         Table privileges are NOT changed: the privilege roles keep exactly the grants the migrations gave them.
--
-- Changes NO table, row, policy, owner or existing role. Creates two roles, two memberships, two CONNECT grants
-- and two comments, in one transaction.
--
-- Run as the migration owner / superuser with psql (PostgreSQL 16+):
--   psql -v ON_ERROR_STOP=1 -v expected_db=vapt360 -v expected_revision=e5a7c9b1d3f4 \
--        -v api_verifier='SCRAM-SHA-256$4096:...' -v worker_verifier='SCRAM-SHA-256$4096:...' \
--        -d vapt360 -f p0_runtime_logins.sql
-- The verifiers come from infra/database/scram_verifier.py (the plaintext password never reaches the server
-- or its logs). Prefer piping the \set lines through stdin over putting them on a command line.
\set ON_ERROR_STOP on
\if :{?expected_db}
\else
  \echo 'ERROR: -v expected_db=<database> is required'
  \quit
\endif
\if :{?expected_revision}
\else
  \echo 'ERROR: -v expected_revision=<alembic revision> is required'
  \quit
\endif
\if :{?api_verifier}
\else
  \echo 'ERROR: -v api_verifier=<SCRAM verifier> is required'
  \quit
\endif
\if :{?worker_verifier}
\else
  \echo 'ERROR: -v worker_verifier=<SCRAM verifier> is required'
  \quit
\endif

BEGIN;
SELECT set_config('vapt360_p0.expected_db', :'expected_db', true),
       set_config('vapt360_p0.expected_revision', :'expected_revision', true),
       set_config('vapt360_p0.api_verifier', :'api_verifier', true),
       set_config('vapt360_p0.worker_verifier', :'worker_verifier', true) \gset discard_

DO $pre$
DECLARE
    rev text;
BEGIN
    IF current_database() <> current_setting('vapt360_p0.expected_db') THEN
        RAISE EXCEPTION 'connected to %, expected %', current_database(), current_setting('vapt360_p0.expected_db');
    END IF;
    SELECT version_num INTO rev FROM alembic_version;
    IF rev IS DISTINCT FROM current_setting('vapt360_p0.expected_revision') THEN
        RAISE EXCEPTION 'schema revision is %, expected %', rev, current_setting('vapt360_p0.expected_revision');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vapt360_app'
                   AND NOT rolsuper AND NOT rolbypassrls AND NOT rolcanlogin AND NOT rolcreaterole) THEN
        RAISE EXCEPTION 'vapt360_app is missing or is not a NOLOGIN, non-superuser, non-BYPASSRLS role';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vapt360_worker'
                   AND NOT rolsuper AND NOT rolbypassrls AND NOT rolcanlogin AND NOT rolcreaterole) THEN
        RAISE EXCEPTION 'vapt360_worker is missing or is not a NOLOGIN, non-superuser, non-BYPASSRLS role';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname IN ('vapt360_api_login', 'vapt360_worker_login')) THEN
        RAISE EXCEPTION 'vapt360_api_login / vapt360_worker_login already exist; nothing changed';
    END IF;
    IF current_setting('vapt360_p0.api_verifier') NOT LIKE 'SCRAM-SHA-256$4096:%'
       OR current_setting('vapt360_p0.worker_verifier') NOT LIKE 'SCRAM-SHA-256$4096:%' THEN
        RAISE EXCEPTION 'verifiers must be SCRAM-SHA-256 verifiers, never plaintext passwords';
    END IF;
    -- No public table may lack RLS while it carries tenant columns (the runtime check refuses to start then).
    IF EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
               WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
                 AND EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND NOT a.attisdropped
                             AND a.attname IN ('organization_id', 'project_id'))
                 AND (NOT c.relrowsecurity OR NOT EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid))) THEN
        RAISE EXCEPTION 'a tenant table has no RLS or no policy; fix the schema first';
    END IF;
END
$pre$;

DO $create$
BEGIN
    EXECUTE format('CREATE ROLE vapt360_api_login LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE '
                   'NOREPLICATION INHERIT CONNECTION LIMIT 40 PASSWORD %L',
                   current_setting('vapt360_p0.api_verifier'));
    EXECUTE format('CREATE ROLE vapt360_worker_login LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE '
                   'NOREPLICATION INHERIT CONNECTION LIMIT 20 PASSWORD %L',
                   current_setting('vapt360_p0.worker_verifier'));
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO vapt360_api_login, vapt360_worker_login', current_database());
END
$create$;

GRANT vapt360_app TO vapt360_api_login WITH INHERIT TRUE, SET TRUE;
GRANT vapt360_worker TO vapt360_worker_login WITH INHERIT TRUE, SET TRUE;
COMMENT ON ROLE vapt360_api_login IS 'VAPT360 API runtime login (P0-1, 2026-12-11): member of vapt360_app only; no superuser, no BYPASSRLS, owns nothing';
COMMENT ON ROLE vapt360_worker_login IS 'VAPT360 worker runtime login (P0-1, 2026-12-11): member of vapt360_worker only; no superuser, no BYPASSRLS, owns nothing';

-- Post-conditions inside the same transaction: any surprise rolls everything back.
DO $post$
BEGIN
    IF EXISTS (
        WITH RECURSIVE reach(login, oid) AS (
            SELECT rolname, oid FROM pg_roles WHERE rolname IN ('vapt360_api_login', 'vapt360_worker_login')
            UNION
            SELECT r.login, m.roleid FROM pg_auth_members m JOIN reach r ON m.member = r.oid)
        SELECT 1 FROM reach JOIN pg_roles ro ON ro.oid = reach.oid
        WHERE ro.rolsuper OR ro.rolbypassrls OR ro.rolcreaterole OR ro.rolcreatedb OR ro.rolreplication
           OR ro.rolname LIKE 'pg\_%') THEN
        RAISE EXCEPTION 'a runtime login can reach a privileged role';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
               WHERE n.nspname = 'public'
                 AND (pg_has_role('vapt360_api_login', c.relowner, 'MEMBER')
                      OR pg_has_role('vapt360_worker_login', c.relowner, 'MEMBER'))) THEN
        RAISE EXCEPTION 'a runtime login can become the owner of a public object';
    END IF;
END
$post$;
COMMIT;

\echo 'P0-1 runtime logins created. Next: point the API at vapt360_api_login and the worker at vapt360_worker_login.'
