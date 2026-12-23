CREATE VIEW IF NOT EXISTS $VIEW AS
WITH Observations AS (
    SELECT DISTINCT $COLUMNS FROM CulpritPublishedRangesV1
    WHERE $RANGES
        AND SchemaDigest='$SCHEMA'
        AND CollectedUntil>=$SINCE AND CollectedUntil<={asof:DateTime64(9, 'UTC')}
), Unambiguous AS (
    SELECT RangeId FROM Observations GROUP BY RangeId HAVING count()=1
)
SELECT $COLUMNS FROM Observations WHERE RangeId IN (SELECT RangeId FROM Unambiguous)
