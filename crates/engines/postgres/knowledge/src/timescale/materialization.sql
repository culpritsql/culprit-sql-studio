LEFT JOIN LATERAL (
    SELECT g.mat_hypertable_id, w.watermark, dirty.lowest_modified_value, dirty.greatest_modified_value
    FROM _timescaledb_catalog.continuous_agg g
    JOIN _timescaledb_catalog.continuous_aggs_watermark w ON w.mat_hypertable_id = g.mat_hypertable_id
    LEFT JOIN LATERAL (
        SELECT i.lowest_modified_value, i.greatest_modified_value
        FROM _timescaledb_catalog.continuous_aggs_materialization_invalidation_log i
        WHERE i.materialization_id = g.mat_hypertable_id
            AND i.lowest_modified_value >= -62135596800000000 AND i.lowest_modified_value < w.watermark
        ORDER BY i.lowest_modified_value LIMIT 1
    ) dirty ON true
    WHERE g.user_view_schema = cfg.view_schema::name AND g.user_view_name = cfg.view_name::name
        AND w.watermark BETWEEN -62135596800000000 AND 253402300799999999
        AND EXISTS (SELECT FROM _timescaledb_catalog.dimension d WHERE d.hypertable_id = g.raw_hypertable_id
            AND d.interval_length IS NOT NULL AND d.column_type = 'pg_catalog.timestamptz'::regtype
            AND d.partitioning_func IS NULL)
) frontier ON true
