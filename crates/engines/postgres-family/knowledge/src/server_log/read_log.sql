BEGIN;
CREATE ROLE culprit_log_owner NOLOGIN;
GRANT pg_monitor TO culprit_log_owner;
GRANT EXECUTE ON FUNCTION pg_read_binary_file(text, bigint, bigint, boolean) TO culprit_log_owner;
CREATE SCHEMA IF NOT EXISTS culprit;
CREATE FUNCTION culprit.read_log(file text, start bigint, bytes integer) RETURNS bytea
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF start < 0 OR bytes < 1 OR bytes > 1048576 THEN
    RAISE EXCEPTION 'start must be 0 or more, and bytes from 1 to 1048576';
  END IF;
  IF strpos(file, '/') > 0 OR strpos(file, chr(92)) > 0
    OR NOT (right(file, 5) = '.json' OR right(file, 4) = '.csv')
    OR NOT EXISTS (SELECT FROM pg_ls_logdir() AS listed WHERE listed.name = file) THEN
    RAISE EXCEPTION 'the folder of the server log has no JSON or CSV log with this name';
  END IF;
  RETURN pg_read_binary_file(current_setting('log_directory') || '/' || file, start, bytes, true);
END $$;
ALTER FUNCTION culprit.read_log(text, bigint, integer) OWNER TO culprit_log_owner;
REVOKE EXECUTE ON FUNCTION culprit.read_log(text, bigint, integer) FROM PUBLIC;
GRANT USAGE ON SCHEMA culprit TO culprit_reader;
GRANT EXECUTE ON FUNCTION culprit.read_log(text, bigint, integer) TO culprit_reader;
COMMIT;
