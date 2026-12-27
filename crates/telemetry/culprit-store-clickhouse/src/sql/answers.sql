$PUBLISHED_READS;

CREATE OR REPLACE VIEW $NAnswerCases SQL SECURITY INVOKER AS
$RANKED_CASES
SELECT Rank,Cases,Kind,CaseId,toBool(GoesOn) AS IsOpen,ConfiguredRules,Score,SeenFrom,SeenUntil,Readings,RangeId,BatchId,RowOrdinal FROM Ranked WHERE Rank<=$MOST;

CREATE OR REPLACE VIEW $NAnswerChosenReads SQL SECURITY INVOKER AS
SELECT * FROM $NAnswerReads($ARGS) WHERE RangeId IN (SELECT RangeId FROM $NAnswerCases($ARGS));

$INCIDENT_BATCHES;

$FINDING_BATCHES;

CREATE OR REPLACE VIEW $NAnswersAt SQL SECURITY INVOKER AS
WITH WholeRows AS (
    SELECT 'incident' AS Kind,VictimSummary AS Summary,DeveloperAction AS Action,'null' AS Fix,toJSONString([Verification]) AS Checks,$SHARED
    FROM CulpritIncidentsV1 WHERE (RangeId,BatchId) IN (SELECT RangeId,BatchId FROM $NAnswerIncidentBatches($ARGS))
    UNION DISTINCT
    SELECT 'finding' AS Kind,Summary,JSONExtractString(ifNull(DeveloperAction,''),'summary') AS Action,ifNull(DeveloperAction,'null') AS Fix,Verification AS Checks,$SHARED
    FROM CulpritFindingsV1 WHERE (RangeId,BatchId) IN (SELECT RangeId,BatchId FROM $NAnswerFindingBatches($ARGS))
)
SELECT C.Rank AS Rank,C.Cases AS Cases,C.Kind AS Kind,C.CaseId AS CaseId,if(R.AnalysisId='','rows-missing','complete') AS State,C.IsOpen AS IsOpen,
    R.Title AS Title,R.Headline AS Headline,R.Summary AS Summary,R.Sql AS Sql,R.SqlKind AS SqlKind,R.QueryIds AS QueryIds,R.PlanIds AS PlanIds,
    R.AttributionStatus AS AttributionStatus,R.Confidence AS Confidence,R.ConfidenceReasons AS ConfidenceReasons,C.Score AS Score,R.Shares AS Shares,R.SharesOverDay AS SharesOverDay,R.Waiting AS Waiting,
    R.Claims AS Claims,R.Action AS Action,R.Fix AS Fix,R.Checks AS Verification,R.Caveats AS Caveats,R.Participants AS Participants,R.WaitEdges AS WaitEdges,
    R.SharedWaits AS SharedWaits,R.ResponsibleParts AS ResponsibleParts,C.SeenFrom AS SeenFrom,C.SeenUntil AS SeenUntil,C.Readings AS Readings,
    R.ConnectionAlias AS ConnectionAlias,R.DatabaseName AS DatabaseName,
    if(R.AnalysisId='',NULL,R.OriginalObservedFrom) AS ObservedFrom,if(R.AnalysisId='',NULL,R.OriginalObservedUntil) AS ObservedUntil,
    if(R.AnalysisId='',NULL,R.InputReadComplete) AS InputReadComplete,R.ContextIssues AS ContextIssues,C.ConfiguredRules AS ConfiguredRules,R.AnalysisId AS AnalysisId,C.RangeId AS RangeId
FROM $NAnswerCases($ARGS) AS C ALL LEFT JOIN WholeRows AS R ON C.Kind=R.Kind AND C.RangeId=R.RangeId AND C.BatchId=R.BatchId AND C.RowOrdinal=R.RowOrdinal
ORDER BY Rank ASC;

CREATE OR REPLACE VIEW $NAnswers SQL SECURITY INVOKER AS
SELECT * FROM $NAnswersAt($CURRENT_ARGS) ORDER BY Rank ASC;
