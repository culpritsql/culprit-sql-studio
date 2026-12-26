WITH Analyses AS (
    SELECT CaseId,Score,Revision,parseDateTime64BestEffort(NativeFirstSeenAt,9,'UTC') AS StartedAt,parseDateTime64BestEffort(NativeLastSeenAt,9,'UTC') AS EndedAt,
        Lifecycle NOT IN ('resolved','no-longer-observed','not-followed') AS GoesOn,$IS_CONFIGURED AS ConfiguredRules,RecordedAt,AnalysisId,RangeId,BatchId,RowOrdinal
    FROM CulpritIncidentsV1
    WHERE ContractId=$CONTRACT AND CollectedUntil<=$ASOF AND RangeId IN ($READS) AND StartedAt<$WINDOW_UNTIL
), Incidents AS (
    SELECT *,row_number() OVER (PARTITION BY CaseId,Revision ORDER BY $SHOWN_FIRST,RangeId asc) AS Analysis FROM Analyses
), Found AS (
    SELECT 'incident' AS Kind,CaseId,Score,Revision,StartedAt,EndedAt,GoesOn,ConfiguredRules,RangeId,BatchId,RowOrdinal
    FROM Incidents WHERE Analysis=1
    UNION ALL
    SELECT 'finding' AS Kind,CaseId,Score,toDecimal128(0,0) AS Revision,OriginalObservedFrom AS StartedAt,OriginalObservedUntil AS EndedAt,
        NOT Inactive AS GoesOn,toBool(1) AS ConfiguredRules,RangeId,BatchId,RowOrdinal
    FROM CulpritFindingsV1
    WHERE $COUNTS_FINDING AND ContractId=$CONTRACT AND CollectedUntil<=$ASOF AND RangeId IN ($READS) AND StartedAt<$WINDOW_UNTIL AND (EndedAt>$WINDOW_FROM OR StartedAt>=$WINDOW_FROM)
), Placed AS (
    SELECT *,min(StartedAt) OVER (PARTITION BY Kind,CaseId) AS SeenFrom,max(EndedAt) OVER (PARTITION BY Kind,CaseId) AS SeenUntil,
        uniqExact(RangeId) OVER (PARTITION BY Kind,CaseId) AS Readings,
        row_number() OVER (PARTITION BY Kind,CaseId ORDER BY $NEWEST_FIRST) AS Place
    FROM Found
), Ranked AS (
    SELECT *,row_number() OVER (ORDER BY $WORST_FIRST) AS Rank,count() OVER () AS Cases
    FROM Placed WHERE Place=1 AND (Kind='finding' OR GoesOn OR SeenUntil>=$WINDOW_FROM)
)
