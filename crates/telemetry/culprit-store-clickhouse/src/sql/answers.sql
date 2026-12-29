$PUBLISHED_READS;

CREATE OR REPLACE VIEW $NAnswerCases SQL SECURITY INVOKER AS
$RANKED_CASES
SELECT Rank,Cases,Kind,CaseId,toBool(GoesOn) AS IsOpen,ConfiguredRules,Score,SeenFrom,SeenUntil,Readings,RangeId,BatchId,RowOrdinal FROM Ranked WHERE Rank<=$MOST;

CREATE OR REPLACE VIEW $NAnswersAt SQL SECURITY INVOKER AS
WITH (SELECT groupArray((Rank,Cases,Kind,CaseId,IsOpen,ConfiguredRules,Score,SeenFrom,SeenUntil,Readings,RangeId,BatchId,RowOrdinal)) FROM $NAnswerCases($ARGS)) AS Listed,
(SELECT groupUniqArray(Said.11) FROM (SELECT arrayJoin(Listed) AS Said)) AS Chosen,
ListedCases AS (
    SELECT Said.1 AS Rank,Said.2 AS Cases,Said.3 AS Kind,Said.4 AS CaseId,Said.5 AS IsOpen,Said.6 AS ConfiguredRules,Said.7 AS Score,Said.8 AS SeenFrom,Said.9 AS SeenUntil,Said.10 AS Readings,Said.11 AS RangeId,Said.12 AS BatchId,Said.13 AS RowOrdinal
    FROM (SELECT arrayJoin(Listed) AS Said)
), WholeRows AS (
    SELECT 'incident' AS Kind,VictimSummary AS Summary,DeveloperAction AS Action,'null' AS Fix,toJSONString([Verification]) AS Checks,$SHARED
    FROM CulpritIncidentsV1 WHERE (RangeId,BatchId) IN (SELECT RangeId,BatchId FROM $NIncidentBatches(ranges=Chosen,asof={asof:DateTime64(9, 'UTC')}))
    UNION DISTINCT
    SELECT 'finding' AS Kind,Summary,JSONExtractString(ifNull(DeveloperAction,''),'summary') AS Action,ifNull(DeveloperAction,'null') AS Fix,Verification AS Checks,$SHARED
    FROM CulpritFindingsV1 WHERE (RangeId,BatchId) IN (SELECT RangeId,BatchId FROM $NFindingBatches(ranges=Chosen,asof={asof:DateTime64(9, 'UTC')}))
)
SELECT C.Rank AS Rank,C.Cases AS Cases,C.Kind AS Kind,C.CaseId AS CaseId,if(R.AnalysisId='','rows-missing','complete') AS State,C.IsOpen AS IsOpen,
    R.Title AS Title,R.Headline AS Headline,R.Summary AS Summary,R.Sql AS Sql,R.SqlKind AS SqlKind,R.QueryIds AS QueryIds,R.PlanIds AS PlanIds,
    R.AttributionStatus AS AttributionStatus,R.Confidence AS Confidence,R.ConfidenceReasons AS ConfidenceReasons,C.Score AS Score,R.Shares AS Shares,R.SharesOverDay AS SharesOverDay,R.Waiting AS Waiting,
    R.Claims AS Claims,R.Action AS Action,R.Fix AS Fix,R.Checks AS Verification,R.Caveats AS Caveats,R.Participants AS Participants,R.WaitEdges AS WaitEdges,
    R.SharedWaits AS SharedWaits,R.ResponsibleParts AS ResponsibleParts,C.SeenFrom AS SeenFrom,C.SeenUntil AS SeenUntil,C.Readings AS Readings,
    R.ConnectionAlias AS ConnectionAlias,R.DatabaseName AS DatabaseName,
    if(R.AnalysisId='',NULL,R.OriginalObservedFrom) AS ObservedFrom,if(R.AnalysisId='',NULL,R.OriginalObservedUntil) AS ObservedUntil,
    if(R.AnalysisId='',NULL,R.InputReadComplete) AS InputReadComplete,R.ContextIssues AS ContextIssues,C.ConfiguredRules AS ConfiguredRules,R.AnalysisId AS AnalysisId,C.RangeId AS RangeId
FROM ListedCases AS C ALL LEFT JOIN WholeRows AS R ON C.Kind=R.Kind AND C.RangeId=R.RangeId AND C.BatchId=R.BatchId AND C.RowOrdinal=R.RowOrdinal
ORDER BY Rank ASC;

CREATE OR REPLACE VIEW $NAnswers SQL SECURITY INVOKER AS
SELECT * FROM $NAnswersAt($CURRENT_ARGS) ORDER BY Rank ASC;
