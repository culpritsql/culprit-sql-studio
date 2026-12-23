$PUBLISHED_READS;

CREATE OR REPLACE VIEW $NQueryStoreSelection SQL SECURITY INVOKER AS
WITH Reads AS (
    SELECT ResourceId,SourceId,ifNull(IntervalId,'') AS NativeInterval,assumeNotNull(IntervalFrom) AS StartsAt,assumeNotNull(IntervalUntil) AS EndsAt,
        OutboxId,OwnerEpoch,CaptureSequence,RangeId AS ReadId,ifNull(DatabaseIdentified,false) AS SameDatabase
    FROM $NQueryStorePublished($ARGS) WHERE IntervalFrom<$WINDOW_UNTIL AND IntervalUntil>$WINDOW_FROM
), Grouped AS (
    SELECT ResourceId,SourceId,NativeInterval,min(StartsAt) AS FirstStart,max(EndsAt) AS LastEnd,max(StartsAt) AS LastStart,
        count() AS Revisions,countIf(NOT SameDatabase)=0 AS OneDatabase,
        uniqExact((StartsAt,EndsAt))=1 AND uniqExact(OutboxId)=1 AND uniqExact((OwnerEpoch,CaptureSequence))=count() AS Comparable,
        tupleElement(max((OwnerEpoch,CaptureSequence,ReadId)),3) AS NewestRead
    FROM Reads GROUP BY ResourceId,SourceId,NativeInterval
)
SELECT ResourceId,SourceId,NativeInterval AS IntervalId,FirstStart AS IntervalFrom,LastEnd AS IntervalUntil,Revisions AS PublishedRevisions,
    toBool(OneDatabase) AS DatabaseIdentified,if(OneDatabase AND Comparable,NewestRead,'') AS RangeId
FROM Grouped WHERE LastStart>=$WINDOW_FROM;

CREATE OR REPLACE VIEW $NQueryStoreReads SQL SECURITY INVOKER AS
SELECT * FROM $NQueryStorePublished($ARGS)
WHERE RangeId IN (SELECT RangeId FROM $NQueryStoreSelection($ARGS) WHERE RangeId!='');

$RUNTIME_ROWS;

$WAIT_ROWS;

CREATE OR REPLACE VIEW $NQueryStoreExpectedRows SQL SECURITY INVOKER AS
SELECT RangeId,CollectedUntil,ReferencesComplete,JSONExtractString(SourceDescription,'observation','data','waits','capture') AS WaitCapture,
    arraySum(Batch->if(JSONExtractString(Batch,'table')='CulpritQueryRuntimeV1' AND JSONExtractBool(Batch,'delivery_required'),JSONExtractUInt(Batch,'rows'),0),JSONExtractArrayRaw(Batches)) AS RuntimeRows,
    arraySum(Batch->if(JSONExtractString(Batch,'table')='CulpritQueryWaitsV1' AND JSONExtractBool(Batch,'delivery_required'),JSONExtractUInt(Batch,'rows'),0),JSONExtractArrayRaw(Batches)) AS WaitRows
FROM $NQueryStoreReads($ARGS);

CREATE OR REPLACE VIEW $NQueryStoreIntervals SQL SECURITY INVOKER AS
WITH Selection AS (SELECT * FROM $NQueryStoreSelection($ARGS)),
Unpublished AS (
    SELECT ResourceId,SourceId,ifNull(IntervalId,'') AS NativeInterval,min(assumeNotNull(IntervalFrom)) AS StartsAt,max(assumeNotNull(IntervalUntil)) AS EndsAt
    FROM CulpritQueryRuntimeV1
    WHERE ContractId=$CONTRACT AND ResourceId=$RESOURCE AND CollectedUntil>=$WINDOW_FROM AND CollectedUntil<=$ASOF
        AND $WINDOW AND IntervalFrom>=$WINDOW_FROM AND IntervalFrom<$WINDOW_UNTIL
        AND (SourceId,ifNull(IntervalId,'')) NOT IN (SELECT SourceId,IntervalId FROM Selection)
    GROUP BY ResourceId,SourceId,NativeInterval
), Listed AS (
    SELECT ResourceId,SourceId,IntervalId AS NativeInterval,IntervalFrom AS StartsAt,IntervalUntil AS EndsAt,PublishedRevisions AS Revisions,DatabaseIdentified AS SameDatabase,RangeId AS ReadId FROM Selection
    UNION ALL SELECT ResourceId,SourceId,NativeInterval,StartsAt,EndsAt,toUInt64(0) AS Revisions,toBool(1) AS SameDatabase,'' AS ReadId FROM Unpublished
), VisibleRows AS (
    SELECT RangeId,'runtime' AS Family FROM $NQueryStoreRuntimeRows($ARGS)
    UNION ALL SELECT RangeId,'waits' AS Family FROM $NQueryStoreWaitRows($ARGS)
), Visible AS (
    SELECT RangeId,countIf(Family='runtime') AS RuntimeRows,countIf(Family='waits') AS WaitRows FROM VisibleRows GROUP BY RangeId
), Expected AS (SELECT * FROM $NQueryStoreExpectedRows($ARGS)),
Counted AS (
    SELECT L.ResourceId AS ResourceId,L.SourceId AS SourceId,L.NativeInterval AS NativeInterval,L.StartsAt AS StartsAt,L.EndsAt AS EndsAt,L.Revisions AS Revisions,
        L.SameDatabase AS SameDatabase,L.ReadId AS ReadId,L.ReadId!='' AS OneRead,E.CollectedUntil AS ReadAt,E.ReferencesComplete AS WithReferences,E.WaitCapture AS Capture,
        E.RuntimeRows AS RuntimeExpected,ifNull(V.RuntimeRows,0) AS RuntimeVisible,E.WaitRows AS WaitExpected,ifNull(V.WaitRows,0) AS WaitVisible
    FROM Listed AS L ALL LEFT JOIN Expected AS E ON L.ReadId=E.RangeId ALL LEFT JOIN Visible AS V ON L.ReadId=V.RangeId
)
SELECT ResourceId,SourceId,NativeInterval AS IntervalId,StartsAt AS IntervalFrom,EndsAt AS IntervalUntil,
    multiIf(Revisions=0,'not-published',NOT SameDatabase,'database-not-identified',NOT OneRead,'ambiguous',RuntimeVisible!=RuntimeExpected OR WaitVisible!=WaitExpected,'rows-missing','complete') AS State,
    toBool(OneRead AND RuntimeVisible=RuntimeExpected) AS RuntimeIncluded,
    toBool(OneRead AND WaitVisible=WaitExpected AND Capture='enabled') AS WaitsIncluded,
    if(OneRead,if(Capture='','unknown',Capture),NULL) AS WaitCapture,Revisions AS PublishedRevisions,if(OneRead,ReadAt,NULL) AS CollectedUntil,
    if(OneRead,RuntimeExpected,NULL) AS ExpectedRuntimeRows,if(OneRead,RuntimeVisible,NULL) AS VisibleRuntimeRows,
    if(OneRead,WaitExpected,NULL) AS ExpectedWaitRows,if(OneRead,WaitVisible,NULL) AS VisibleWaitRows,
    if(OneRead,toBool(WithReferences),NULL) AS ReferencesComplete,if(OneRead,ReadId,NULL) AS RangeId
FROM Counted;

CREATE OR REPLACE VIEW $NQueryStoreRuntime SQL SECURITY INVOKER AS
SELECT ResourceId,SourceId,IntervalId,IntervalFrom,IntervalUntil,NativeRowId,NativeDimensions,NativeCohort,NativeReferences,QueryDefinitionId,PlanDefinitionId,
    Executions,Metrics,PageServerReads,FirstExecutionAt,LastExecutionAt,ReferencesComplete,CollectedFrom,CollectedUntil,RangeId
FROM $NQueryStoreRuntimeRows($ARGS)
WHERE RangeId IN (SELECT assumeNotNull(RangeId) FROM $NQueryStoreIntervals($ARGS) WHERE RuntimeIncluded);

CREATE OR REPLACE VIEW $NQueryStoreWaits SQL SECURITY INVOKER AS
SELECT ResourceId,SourceId,IntervalId,IntervalFrom,IntervalUntil,NativeRowId,NativeDimensions,NativeCohort,NativeReferences,QueryDefinitionId,PlanDefinitionId,
    WaitCategory,WaitCategoryDescription,TimeUnit,TotalWait,AverageWait,MinimumWait,MaximumWait,LastWait,WaitStandardDeviation,ExecutionOutcomeDescription,
    ReferencesComplete,CollectedFrom,CollectedUntil,RangeId
FROM $NQueryStoreWaitRows($ARGS)
WHERE RangeId IN (SELECT assumeNotNull(RangeId) FROM $NQueryStoreIntervals($ARGS) WHERE WaitsIncluded);

CREATE OR REPLACE VIEW $NQueryStoreIntervalsDuring SQL SECURITY INVOKER AS
SELECT * FROM $NQueryStoreIntervals($CURRENT_ARGS);

CREATE OR REPLACE VIEW $NQueryStoreRuntimeDuring SQL SECURITY INVOKER AS
SELECT * FROM $NQueryStoreRuntime($CURRENT_ARGS);

CREATE OR REPLACE VIEW $NQueryStoreWaitsDuring SQL SECURITY INVOKER AS
SELECT * FROM $NQueryStoreWaits($CURRENT_ARGS);
