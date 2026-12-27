WITH Found AS (
    SELECT RangeId,CaseId,CheckId,OriginalObservedUntil,RecordedAt AS InterpretationRecordedAt,FindingId FROM CulpritFindingsV1
    WHERE $STORED AND DatabaseSelector={database:String} AND NOT Inactive AND OriginalObservedUntil>=$WINDOW_FROM AND OriginalObservedUntil<=$WINDOW_UNTIL
        AND JSONExtractString(ifNull(Outlook,''),'kind')!='' AND RangeId IN (SELECT RangeId FROM $PUBLISHED) AND (RangeId,CaseId) NOT IN ($OVERRULED_FINDINGS)
    ORDER BY $JUDGED_LAST_FIRST LIMIT 1 BY CaseId
), Judged AS (
    SELECT arrayJoin(JSONExtract(ifNull(ConclusiveChecks,'[]'),'Array(String)')) AS JudgedCheck,max(ObservedUntil) AS LastJudgedAt
    FROM $PUBLISHED WHERE ObservedUntil>=$WINDOW_FROM AND ObservedUntil<=$WINDOW_UNTIL GROUP BY JudgedCheck
)
SELECT RangeId FROM Found ANY LEFT JOIN Judged ON CheckId=JudgedCheck WHERE ifNull(OriginalObservedUntil>=LastJudgedAt,1)
