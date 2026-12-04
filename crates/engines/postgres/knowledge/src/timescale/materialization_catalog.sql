-- A fingerprint is available only for the extension-owned tables and typed columns this read needs.
SELECT pg_catalog.string_agg(c.oid::text || '.' || a.attnum::text, ',' ORDER BY r.rel, r.col)
FROM (VALUES
    ('continuous_agg', 'mat_hypertable_id', 'integer'), ('continuous_agg', 'raw_hypertable_id', 'integer'),
    ('continuous_agg', 'user_view_schema', 'name'), ('continuous_agg', 'user_view_name', 'name'),
    ('continuous_aggs_watermark', 'mat_hypertable_id', 'integer'), ('continuous_aggs_watermark', 'watermark', 'bigint'),
    ('dimension', 'hypertable_id', 'integer'), ('dimension', 'column_type', 'regtype'),
    ('dimension', 'interval_length', 'bigint'), ('dimension', 'partitioning_func', 'name'),
    ('continuous_aggs_materialization_invalidation_log', 'materialization_id', 'integer'),
    ('continuous_aggs_materialization_invalidation_log', 'lowest_modified_value', 'bigint'),
    ('continuous_aggs_materialization_invalidation_log', 'greatest_modified_value', 'bigint')
) AS r(rel, col, typ)
LEFT JOIN pg_catalog.pg_namespace n ON n.nspname = '_timescaledb_catalog'
LEFT JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = r.rel::name
    AND c.relkind = 'r' AND pg_catalog.has_schema_privilege(n.oid, 'USAGE') AND pg_catalog.has_table_privilege(c.oid, 'SELECT')
    AND EXISTS (SELECT FROM pg_catalog.pg_depend d WHERE d.classid = 'pg_catalog.pg_class'::regclass
        AND d.objid = c.oid AND d.refclassid = 'pg_catalog.pg_extension'::regclass
        AND d.refobjid = e.oid AND d.deptype = 'e')
LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attname = r.col::name
    AND a.atttypid = r.typ::regtype AND a.attnum > 0 AND NOT a.attisdropped
HAVING count(a.attnum) = count(*)
