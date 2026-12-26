WITH Answers AS (
    SELECT 'incident' AS Kind,CaseId,Score,Revision,parseDateTime64BestEffort(NativeFirstSeenAt,9,'UTC') AS StartedAt,parseDateTime64BestEffort(NativeLastSeenAt,9,'UTC') AS EndedAt,
        Lifecycle NOT IN ($ENDED) AS GoesOn,RangeId,BatchId,RowOrdinal
    FROM CulpritIncidentsV1 WHERE $STORED AND StartedAt<$WINDOW_UNTIL
    UNION ALL
    SELECT 'finding' AS Kind,CaseId,Score,toDecimal128(0,0) AS Revision,OriginalObservedFrom AS StartedAt,OriginalObservedUntil AS EndedAt,
        NOT Inactive AS GoesOn,RangeId,BatchId,RowOrdinal
    FROM CulpritFindingsV1 WHERE $STORED AND StartedAt<$WINDOW_UNTIL AND (EndedAt>$WINDOW_FROM OR StartedAt>=$WINDOW_FROM)
        AND (RangeId,CaseId) NOT IN ($OVERRULED_FINDINGS)
), Found AS (
    SELECT * FROM (
        SELECT *,if(Kind='finding',1,row_number() OVER (PARTITION BY Kind,CaseId,Revision ORDER BY $SHOWN_FIRST,RangeId asc)) AS Analysis
        FROM Answers ALL INNER JOIN ($ANALYSES) AS A USING (RangeId)
    ) WHERE Analysis=1
), Placed AS (
    SELECT *,min(StartedAt) OVER (PARTITION BY Kind,CaseId) AS SeenFrom,max(EndedAt) OVER (PARTITION BY Kind,CaseId) AS SeenUntil,
        uniqExact(JudgedRead) OVER (PARTITION BY Kind,CaseId) AS Readings,
        row_number() OVER (PARTITION BY Kind,CaseId ORDER BY $NEWEST_FIRST) AS Place
    FROM Found
), Ranked AS (
    SELECT *,row_number() OVER (ORDER BY $WORST_FIRST) AS Rank,count() OVER () AS Cases
    FROM Placed WHERE Place=1 AND (Kind='finding' OR GoesOn OR SeenUntil>=$WINDOW_FROM)
)
