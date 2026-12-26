WITH Since AS (
    SELECT ObservationId,SourceId,IntervalId,IntervalFrom,IntervalUntil,JSONExtractString(SourceDescription,'observation','kind') AS Kind,
        coalesce(IntervalFrom,ObservedFrom,ObservedAt,CollectedFrom) AS AboutFrom,coalesce(IntervalUntil,ObservedUntil,ObservedAt,CollectedUntil) AS AboutUntil,
        if(Kind={analysis:String},JSONExtractArrayRaw(SourceDescription,'observation','data','inputs'),[]) AS Inputs
    FROM $PUBLISHED AND CollectedUntil>=$WINDOW_FROM
), Analyzed AS (
    SELECT JSONExtractString(Input,'capture','capture','observation_id') AS InputId,JSONExtractString(Input,'role')={observed:String} AS IsObserved
    FROM Since ARRAY JOIN Inputs AS Input
), Unread AS (
    SELECT SourceId,IntervalId FROM Since WHERE Kind={history:String} AND IntervalFrom<$WINDOW_UNTIL AND IntervalUntil>$WINDOW_FROM
    GROUP BY SourceId,IntervalId HAVING countIf(ObservationId IN (SELECT InputId FROM Analyzed))=0
), Recent AS (
    SELECT IntervalFrom AS StartedAt,IntervalUntil AS EndedAt,min(CollectedUntil) AS ArrivedAt
    FROM $PUBLISHED AND CollectedUntil>=$WINDOW_FROM-INTERVAL $LOOKBACK DAY AND CollectedUntil>=IntervalUntil AND JSONExtractString(SourceDescription,'observation','kind')={history:String}
    GROUP BY StartedAt,EndedAt ORDER BY EndedAt DESC,StartedAt ASC LIMIT $RECENT
)
SELECT ifNull((SELECT count() FROM Unread),0) AS Unanalyzed,
    ifNull((SELECT uniqExact(ObservationId) FROM Since WHERE Kind!={analysis:String} AND AboutFrom<$WINDOW_UNTIL AND (AboutUntil>$WINDOW_FROM OR AboutFrom>=$WINDOW_FROM)),0) AS Captures,
    ifNull((SELECT uniqExact(InputId) FROM Analyzed WHERE IsObserved AND InputId NOT IN (SELECT ObservationId FROM $PUBLISHED)),0) AS Awaited,
    ifNull((SELECT if(count()=0,'',concat(replaceOne(toString(max(CollectedUntil)),' ','T'),'Z')) FROM $PUBLISHED),'') AS NewestAt,
    ifNull((SELECT toJSONString(groupArray(toJSONString([concat(replaceOne(toString(StartedAt),' ','T'),'Z'),concat(replaceOne(toString(EndedAt),' ','T'),'Z'),concat(replaceOne(toString(ArrivedAt),' ','T'),'Z')]))) FROM Recent),'[]') AS History
