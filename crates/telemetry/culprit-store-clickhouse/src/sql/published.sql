CREATE VIEW IF NOT EXISTS $VIEW AS
SELECT $COLUMNS FROM (
    SELECT *,count() OVER (PARTITION BY RangeId) AS Versions FROM (
        SELECT DISTINCT $COLUMNS FROM CulpritPublishedRangesV1
        WHERE $RANGES
            AND SchemaDigest='$SCHEMA'
            AND CollectedUntil>=$SINCE AND CollectedUntil<={asof:DateTime64(9, 'UTC')}
    )
) WHERE Versions=1