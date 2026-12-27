$PUBLISHED_READS;

CREATE OR REPLACE VIEW $NQueryStoreSelection SQL SECURITY INVOKER AS
WITH Reads AS (
    SELECT ResourceId,SourceId,ifNull(IntervalId,'') AS NativeInterval,assumeNotNull(IntervalFrom) AS StartsAt,assumeNotNull(IntervalUntil) AS EndsAt,
        OutboxId,ifNull(DatabaseIdentified,false) AS SameDatabase,
        -- The first three order the reads, and no two are the same. The rest is what the views below need of the newest.
        CAST((OwnerEpoch,CaptureSequence,RangeId,ContractId,ResourceKind,ManifestSha256,SchemaDigest,OutboxId,ReferencesComplete,CollectedUntil,Batches,
            JSONExtractString(SourceDescription,'observation','data','waits','capture'))
            AS Tuple(OwnerEpoch Int64,CaptureSequence Int64,RangeId String,ContractId String,ResourceKind String,ManifestSha256 String,SchemaDigest String,
            OutboxId String,ReferencesComplete Bool,CollectedUntil DateTime64(9,'UTC'),Batches String,WaitCapture String)) AS Read
    FROM $NQueryStorePublished($ARGS) WHERE IntervalFrom<$WINDOW_UNTIL AND IntervalUntil>$WINDOW_FROM
), Grouped AS (
    SELECT ResourceId,SourceId,NativeInterval,min(StartsAt) AS FirstStart,max(EndsAt) AS LastEnd,max(StartsAt) AS LastStart,
        count() AS Revisions,countIf(NOT SameDatabase)=0 AS OneDatabase,
        uniqExact((StartsAt,EndsAt))=1 AND uniqExact(OutboxId)=1 AND uniqExact((Read.OwnerEpoch,Read.CaptureSequence))=count() AS Comparable,
        max(Read) AS Newest
    FROM Reads GROUP BY ResourceId,SourceId,NativeInterval
)
SELECT ResourceId,SourceId,NativeInterval AS IntervalId,FirstStart AS IntervalFrom,LastEnd AS IntervalUntil,Revisions AS PublishedRevisions,
    toBool(OneDatabase) AS DatabaseIdentified,if(OneDatabase AND Comparable,Newest.RangeId,'') AS RangeId,
    Newest.ContractId AS ContractId,Newest.ResourceKind AS ResourceKind,Newest.ManifestSha256 AS ManifestSha256,Newest.SchemaDigest AS SchemaDigest,
    Newest.OutboxId AS OutboxId,Newest.OwnerEpoch AS OwnerEpoch,Newest.CaptureSequence AS CaptureSequence,
    Newest.ReferencesComplete AS ReferencesComplete,Newest.CollectedUntil AS CollectedUntil,Newest.Batches AS Batches,Newest.WaitCapture AS WaitCapture,
    arraySum(Batch->if(JSONExtractString(Batch,'table')='CulpritQueryRuntimeV1' AND JSONExtractBool(Batch,'delivery_required'),JSONExtractUInt(Batch,'rows'),0),JSONExtractArrayRaw(Newest.Batches)) AS RuntimeRows,
    arraySum(Batch->if(JSONExtractString(Batch,'table')='CulpritQueryWaitsV1' AND JSONExtractBool(Batch,'delivery_required'),JSONExtractUInt(Batch,'rows'),0),JSONExtractArrayRaw(Newest.Batches)) AS WaitRows
FROM Grouped WHERE LastStart>=$WINDOW_FROM;

CREATE OR REPLACE VIEW $NQueryStoreReads SQL SECURITY INVOKER AS
SELECT * FROM $NQueryStoreSelection($ARGS) WHERE RangeId!='';

$RUNTIME_BATCHES;

$WAIT_BATCHES;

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
    SELECT ResourceId,SourceId,IntervalId AS NativeInterval,IntervalFrom AS StartsAt,IntervalUntil AS EndsAt,PublishedRevisions AS Revisions,DatabaseIdentified AS SameDatabase,
        RangeId AS ReadId,CollectedUntil AS ReadAt,ReferencesComplete AS WithReferences,WaitCapture AS Capture,RuntimeRows AS RuntimeExpected,WaitRows AS WaitExpected FROM Selection
    UNION ALL SELECT ResourceId,SourceId,NativeInterval,StartsAt,EndsAt,toUInt64(0) AS Revisions,toBool(1) AS SameDatabase,
        '' AS ReadId,StartsAt AS ReadAt,false AS WithReferences,'' AS Capture,toUInt64(0) AS RuntimeExpected,toUInt64(0) AS WaitExpected FROM Unpublished
), VisibleRows AS (
    SELECT RangeId,FoundRows AS RuntimeRows,toUInt64(0) AS WaitRows FROM $NQueryStoreRuntimeBatches($ARGS)
    UNION ALL SELECT RangeId,toUInt64(0) AS RuntimeRows,FoundRows AS WaitRows FROM $NQueryStoreWaitBatches($ARGS)
), Visible AS (
    SELECT RangeId,sum(RuntimeRows) AS RuntimeVisible,sum(WaitRows) AS WaitVisible FROM VisibleRows GROUP BY RangeId
), Counted AS (
    SELECT L.*,L.ReadId!='' AS OneRead,ifNull(V.RuntimeVisible,0) AS RuntimeVisible,ifNull(V.WaitVisible,0) AS WaitVisible
    FROM Listed AS L ALL LEFT JOIN Visible AS V ON L.ReadId=V.RangeId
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
WITH Visible AS (SELECT RangeId,sum(FoundRows) AS VisibleRows FROM $NQueryStoreRuntimeBatches($ARGS) GROUP BY RangeId),
Included AS (
    SELECT R.RangeId AS RangeId FROM $NQueryStoreReads($ARGS) AS R ALL INNER JOIN Visible AS V ON R.RangeId=V.RangeId
    WHERE V.VisibleRows=R.RuntimeRows
)
SELECT ResourceId,SourceId,IntervalId,IntervalFrom,IntervalUntil,NativeRowId,NativeDimensions,NativeCohort,NativeReferences,QueryDefinitionId,PlanDefinitionId,
    Executions,Metrics,PageServerReads,IsForced,FirstExecutionAt,LastExecutionAt,ReferencesComplete,CollectedFrom,CollectedUntil,RangeId
FROM (SELECT DISTINCT $RUNTIME_COLUMNS FROM CulpritQueryRuntimeV1 WHERE RangeId IN (SELECT RangeId FROM Included));

CREATE OR REPLACE VIEW $NQueryStoreWaits SQL SECURITY INVOKER AS
WITH Visible AS (SELECT RangeId,sum(FoundRows) AS VisibleRows FROM $NQueryStoreWaitBatches($ARGS) GROUP BY RangeId),
Included AS (
    SELECT R.RangeId AS RangeId FROM $NQueryStoreReads($ARGS) AS R ALL INNER JOIN Visible AS V ON R.RangeId=V.RangeId
    WHERE V.VisibleRows=R.WaitRows AND R.WaitCapture='enabled'
)
SELECT ResourceId,SourceId,IntervalId,IntervalFrom,IntervalUntil,NativeRowId,NativeDimensions,NativeCohort,NativeReferences,QueryDefinitionId,PlanDefinitionId,
    WaitCategory,WaitCategoryDescription,TimeUnit,TotalWait,AverageWait,MinimumWait,MaximumWait,LastWait,WaitStandardDeviation,ExecutionOutcomeDescription,
    ReferencesComplete,CollectedFrom,CollectedUntil,RangeId
FROM (SELECT DISTINCT $WAIT_COLUMNS FROM CulpritQueryWaitsV1 WHERE RangeId IN (SELECT RangeId FROM Included));

CREATE OR REPLACE VIEW $NQueryStoreIntervalsDuring SQL SECURITY INVOKER AS
SELECT * FROM $NQueryStoreIntervals($CURRENT_ARGS);

CREATE OR REPLACE VIEW $NQueryStoreRuntimeDuring SQL SECURITY INVOKER AS
SELECT * FROM $NQueryStoreRuntime($CURRENT_ARGS);

CREATE OR REPLACE VIEW $NQueryStoreWaitsDuring SQL SECURITY INVOKER AS
SELECT * FROM $NQueryStoreWaits($CURRENT_ARGS);
