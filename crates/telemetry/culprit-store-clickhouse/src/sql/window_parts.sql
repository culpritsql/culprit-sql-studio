WITH Published AS (
    SELECT DISTINCT RangeId,LogicalSourceId,ifNull(Dataset,'') AS Kind,CollectedUntil AS CollectedAt,JSONExtractString(SourceDescription,'observation','kind') AS Observation,
        coalesce(IntervalFrom,ObservedFrom,ObservedAt,CollectedFrom) AS AboutFrom,coalesce(IntervalUntil,ObservedUntil,ObservedAt,CollectedUntil) AS AboutUntil,
        arraySum(Batch->JSONExtractUInt(Batch,'rows'),JSONExtractArrayRaw(Batches)) AS Rows
    FROM $PUBLISHED
), Heads AS (
    SELECT Kind,Newest,max(Moment) AS Explains FROM (
        SELECT Kind,Moment,max(CollectedAt) AS Newest FROM Published ARRAY JOIN {catalogs_as_of:Array(Int64)} AS Moment
        WHERE Kind IN ($CATALOGS) AND CollectedAt<=fromUnixTimestamp64Nano(Moment)
        GROUP BY Kind,Moment
    ) GROUP BY Kind,Newest
), Catalogs AS (
    SELECT Published.RangeId AS RangeId,Published.Rows AS Rows,Heads.Explains AS Explains
    FROM Published INNER JOIN Heads ON Published.Kind=Heads.Kind AND Published.CollectedAt=Heads.Newest
)
SELECT RangeId FROM (
    SELECT RangeId,toUInt64(0) AS Turn,Explains,Rows FROM Catalogs
    UNION ALL
    SELECT RangeId,row_number() OVER (PARTITION BY LogicalSourceId,Kind ORDER BY Rows=0 ASC,AboutUntil DESC,RangeId ASC) AS Turn,toInt64(0) AS Explains,Rows
    FROM Published
    WHERE CollectedAt>=$WINDOW_FROM AND Observation NOT IN ({analysis:String},{history:String})
        AND AboutFrom<$WINDOW_UNTIL AND (AboutUntil>$WINDOW_FROM OR AboutFrom>=$WINDOW_FROM) AND RangeId NOT IN (SELECT RangeId FROM Catalogs)
)
ORDER BY Turn ASC,Explains DESC,Rows ASC,RangeId ASC
LIMIT $LIMIT
