-- Rollback of p0_runtime_logins.sql: remove the two runtime logins. Changes no table, row, policy or other role.
-- Run ONLY after the API and the worker are pointed back at their previous login (otherwise they cannot connect).
--   psql -v ON_ERROR_STOP=1 -v expected_db=vapt360 -d vapt360 -f p0_runtime_logins_rollback.sql
\set ON_ERROR_STOP on
\if :{?expected_db}
\else
  \echo 'ERROR: -v expected_db=<database> is required'
  \quit
\endif
BEGIN;
SELECT set_config('vapt360_p0.expected_db', :'expected_db', true) \gset discard_
DO $rb$
DECLARE
    db text;
BEGIN
    IF current_database() <> current_setting('vapt360_p0.expected_db') THEN
        RAISE EXCEPTION 'connected to %, expected %', current_database(), current_setting('vapt360_p0.expected_db');
    END IF;
    IF EXISTS (SELECT 1 FROM pg_stat_activity WHERE usename IN ('vapt360_api_login', 'vapt360_worker_login')) THEN
        RAISE EXCEPTION 'runtime logins still have sessions; stop the API/worker (or repoint them) first';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vapt360_api_login') THEN
        REVOKE vapt360_app FROM vapt360_api_login;
        FOR db IN SELECT datname FROM pg_database WHERE has_database_privilege('vapt360_api_login', datname, 'CONNECT')
                                                    AND datacl::text LIKE '%vapt360_api_login=%' LOOP
            EXECUTE format('REVOKE CONNECT ON DATABASE %I FROM vapt360_api_login', db);
        END LOOP;
        DROP ROLE vapt360_api_login;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vapt360_worker_login') THEN
        REVOKE vapt360_worker FROM vapt360_worker_login;
        FOR db IN SELECT datname FROM pg_database WHERE has_database_privilege('vapt360_worker_login', datname, 'CONNECT')
                                                    AND datacl::text LIKE '%vapt360_worker_login=%' LOOP
            EXECUTE format('REVOKE CONNECT ON DATABASE %I FROM vapt360_worker_login', db);
        END LOOP;
        DROP ROLE vapt360_worker_login;
    END IF;
END
$rb$;
COMMIT;
\echo 'P0-1 runtime logins removed.'
