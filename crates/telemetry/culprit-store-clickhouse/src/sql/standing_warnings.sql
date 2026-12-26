WITH Found AS (
    SELECT CaseId,argMax((RangeId,CheckId),OriginalObservedUntil) AS Newest,max(OriginalObservedUntil) AS FoundAt FROM {findings}
    WHERE ContractId={{contract:String}} AND SchemaDigest={{schema:String}} AND DatabaseSelector={{database:String}} AND NOT Inactive
    AND OriginalObservedUntil>=fromUnixTimestamp64Nano({{from:Int64}}) AND OriginalObservedUntil<=fromUnixTimestamp64Nano({{until:Int64}})
    AND JSONExtractString(ifNull(Outlook,''),'kind')!='' AND RangeId IN (SELECT RangeId {analyses})
    GROUP BY CaseId
),
Judged AS (
    SELECT JSONExtractString(State,'check') AS JudgedCheck,max(JudgedAt) AS LastJudgedAt FROM (
        SELECT parseDateTime64BestEffortOrNull(JSONExtractString(SourceDescription,'observation','data','observed_until'),9,'UTC') AS JudgedAt,
            arrayJoin(JSONExtractArrayRaw(SourceDescription,'observation','data','finding_evaluations','checks')) AS State {analyses}
    )
    WHERE JudgedAt>=fromUnixTimestamp64Nano({{from:Int64}}) AND JudgedAt<=fromUnixTimestamp64Nano({{until:Int64}})
    AND JSONExtractString(State,'check') IN (SELECT Newest.2 FROM Found) AND JSONExtractUInt(State,'unlisted')=0
    AND if(JSONExtractString(State,'reason')='',JSONExtractString(State,'status') IN ({conclusive}),JSONExtractString(State,'status') IN ({conclusive_if_limited}))
    GROUP BY JudgedCheck
)
SELECT Newest.1 FROM Found ANY LEFT JOIN Judged ON Newest.2=JudgedCheck WHERE ifNull(FoundAt>=LastJudgedAt,1)