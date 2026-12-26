CREATE VIEW IF NOT EXISTS $VIEW AS
WITH Stored AS (
    SELECT $COLUMNS FROM CulpritPublishedRangesV1
    WHERE $ARCHIVE
        AND SchemaDigest='$SCHEMA'
        AND CollectedUntil>=$SINCE AND CollectedUntil<={asof:DateTime64(9, 'UTC')}
), Contradicting AS (
    SELECT RangeId FROM (
        SELECT DISTINCT $COLUMNS FROM Stored WHERE RangeId IN (SELECT RangeId FROM Stored GROUP BY RangeId HAVING count()>1)
    ) GROUP BY RangeId HAVING count()>1
)
SELECT $COLUMNS FROM Stored WHERE $CHOSEN AND RangeId NOT IN (SELECT RangeId FROM Contradicting) LIMIT 1 BY RangeId
