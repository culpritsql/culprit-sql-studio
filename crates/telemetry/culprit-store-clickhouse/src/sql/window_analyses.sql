$RANKED_CASES, Histories AS (
    SELECT toString(ObservationId) AS HistoryId FROM $PUBLISHED AND JSONExtractString(SourceDescription,'observation','kind')={history:String} AND IntervalFrom<$WINDOW_UNTIL AND IntervalUntil>$WINDOW_FROM
), Known AS (
    SELECT DISTINCT RangeId,ObservedUntil AS Seen,
        JSONExtractUInt(SourceDescription,'observation','data','counts','incidents')+JSONExtractUInt(SourceDescription,'observation','data','counts','findings')+JSONExtractUInt(SourceDescription,'observation','data','counts','changes') AS Announced,
        0 AS Stored,1 AS IsLooked,ifNull(DatabaseSelector={database:String},0) AS IsOwn,0 AS CaseRank,'' AS HeldCase
    FROM $PUBLISHED AND CollectedUntil>=$WINDOW_FROM AND JSONExtractString(SourceDescription,'observation','kind')={analysis:String}
        AND (isNull(ObservedFrom) OR isNull(ObservedUntil) OR (ObservedFrom<$WINDOW_UNTIL AND (ObservedUntil>$WINDOW_FROM OR ObservedFrom>=$WINDOW_FROM))
            OR hasAny(arrayMap(input->JSONExtractString(input,'capture','capture','observation_id'),JSONExtractArrayRaw(SourceDescription,'observation','data','inputs')),(SELECT groupArray(HistoryId) FROM Histories)))
    UNION ALL
    SELECT RangeId,NULL AS Seen,0 AS Announced,1 AS Stored,0 AS IsLooked,0 AS IsOwn,0 AS CaseRank,'' AS HeldCase FROM (
        SELECT DISTINCT RangeId,BatchId,RowOrdinal FROM $INCIDENTS WHERE $STORED
        UNION ALL SELECT DISTINCT RangeId,BatchId,RowOrdinal FROM $FINDINGS WHERE $STORED
        UNION ALL SELECT DISTINCT RangeId,BatchId,RowOrdinal FROM $CHANGES WHERE $STORED
    )
    UNION ALL
    SELECT RangeId,NULL AS Seen,0 AS Announced,0 AS Stored,0 AS IsLooked,0 AS IsOwn,Rank AS CaseRank,
        toJSONString([toString(Kind),toString(CaseId),concat(replaceOne(toString(SeenFrom),' ','T'),'Z'),concat(replaceOne(toString(SeenUntil),' ','T'),'Z'),toString(Readings)]) AS HeldCase
    FROM Ranked
), Together AS (
    SELECT RangeId,max(Seen) AS LastSeen,sum(Announced) AS AnnouncedRows,sum(Stored) AS StoredRows,max(IsLooked) AS WasLooked,max(IsOwn) AS WasOwn,
        minIf(CaseRank,CaseRank>0) AS BestRank,groupArrayIf(HeldCase,HeldCase!='') AS Held
    FROM Known GROUP BY RangeId HAVING WasLooked=1 OR notEmpty(Held)
), Sorted AS (
    SELECT RangeId,Held,multiIf(notEmpty(Held),0,AnnouncedRows>0 OR StoredRows>0,1,2) AS Part,
        row_number() OVER (ORDER BY Part ASC,BestRank ASC,LastSeen DESC NULLS LAST,RangeId ASC) AS Place,
        sum(length(Held)) OVER (ORDER BY Part ASC,BestRank ASC,LastSeen DESC NULLS LAST,RangeId ASC) AS HeldUntil,
        sum(length(Held)) OVER () AS AllCases,sum(WasLooked) OVER () AS AllAnalyses,sum(WasOwn) OVER () AS AllOwn,
        countIf(WasLooked=1 AND (StoredRows<AnnouncedRows OR isNull(LastSeen))) OVER () AS AllUnread
    FROM Together
), Listed AS (
    SELECT *,maxIf(Place,RangeId={after_range:String}) OVER () AS Before FROM Sorted
)
SELECT RangeId,toUInt64(AllCases) AS Cases,toUInt64(AllAnalyses) AS Analyses,toUInt64(AllOwn) AS Own,toUInt64(AllUnread) AS Unread,toUInt64(HeldUntil) AS CasesUntil,toJSONString(Held) AS CasesHere
FROM Listed WHERE (Part<2 OR Place=1) AND Place>Before ORDER BY Place ASC LIMIT $PAGE
