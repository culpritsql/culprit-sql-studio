$SOURCE_READS;

CREATE OR REPLACE VIEW $NSources SQL SECURITY INVOKER AS
WITH Reads AS (
    SELECT ResourceId AS Resource,ResourceKind AS Kind,LogicalSourceId AS Source,SourceId AS Scope,SourceName AS Name,CollectedUntil AS ReadAt,ifNull(InvestigationContext,'null')='null' AS Regular
    FROM $NSourceReads(asof={asof:DateTime64(9, 'UTC')})
), Sources AS (
    SELECT Resource,any(Kind) AS ResourceKind,Source,any(Scope) AS SourceScope,any(Name) AS SourceName,Regular,max(ReadAt) AS LastReadAt,
        minIf(ReadAt,ReadAt>={asof:DateTime64(9, 'UTC')}-toIntervalDay($UNREAD_AFTER_DAYS)) AS FirstReadAt,
        uniqExactIf(intDiv(toUnixTimestamp(ReadAt),$MOMENT_SECONDS),ReadAt>={asof:DateTime64(9, 'UTC')}-toIntervalDay($UNREAD_AFTER_DAYS)) AS Moments
    FROM Reads GROUP BY Resource,Source,Regular
)
SELECT Resource AS ResourceId,ResourceKind,SourceScope AS SourceId,Source AS LogicalSourceId,SourceName,toBool(Regular) AS IsRegular,LastReadAt,
    if(Moments>=$ENOUGH_MOMENTS,intDiv(dateDiff('second',FirstReadAt,LastReadAt),Moments-1),NULL) AS UsualSeconds
FROM Sources;

CREATE OR REPLACE VIEW $NSourceStates SQL SECURITY INVOKER AS
WITH Aged AS (
    SELECT *,dateDiff('second',LastReadAt,{asof:DateTime64(9, 'UTC')}) AS AgeSeconds,
        greatest({max_age_seconds:UInt32},least(ifNull(UsualSeconds*$LATE_AFTER,$LONGEST_DISTANCE),$LONGEST_DISTANCE)) AS LateAfterSeconds
    FROM $NSources(asof={asof:DateTime64(9, 'UTC')})
), Judged AS (
    SELECT *,max(AgeSeconds<=LateAfterSeconds) OVER (PARTITION BY ResourceId,SourceName,IsRegular) AS IsReadSomewhere FROM Aged
)
SELECT ResourceId,ResourceKind,SourceId,LogicalSourceId,SourceName,IsRegular,LastReadAt,UsualSeconds,LateAfterSeconds,
    multiIf({max_age_seconds:UInt32}=0,'invalid-max-age',NOT IsRegular,'on-demand',AgeSeconds<=LateAfterSeconds,'observed-acquisition',IsReadSomewhere,'read-elsewhere',
        AgeSeconds>$UNREAD_AFTER_DAYS*86400,'no-longer-read','stale') AS State
FROM Judged;

$ANALYSIS_READS;

CREATE OR REPLACE VIEW $NNewestAnalyses SQL SECURITY INVOKER AS
SELECT * FROM (
    SELECT RangeId,ResourceId,
        row_number() OVER (PARTITION BY ResourceId ORDER BY CollectedUntil DESC,JudgedReadUntil DESC NULLS LAST,RangeId DESC)=1 AS IsNewest,
        row_number() OVER (PARTITION BY ResourceId,JudgedSourceId ORDER BY JudgedReadUntil DESC NULLS LAST,CollectedUntil DESC,RangeId DESC)=1 AS IsNewestOfSource,
        maxIf(JudgedReadUntil,JSONExtractString(OutputCoverage,'changes','state')='evaluated') OVER (PARTITION BY ResourceId) AS ChangesJudgedAt
    FROM $NAnalysisReads(asof={asof:DateTime64(9, 'UTC')})
) WHERE IsNewest OR IsNewestOfSource;

$CHOSEN_READS;

CREATE OR REPLACE VIEW $NHeaders SQL SECURITY INVOKER AS
SELECT *,JSONExtractRaw(SourceDescription,'observation','data') AS Header FROM $NChosenReads(ranges={ranges:Array(String)},asof={asof:DateTime64(9, 'UTC')});

CREATE OR REPLACE VIEW $NNames SQL SECURITY INVOKER AS
SELECT Resource AS ResourceId,arrayStringConcat(arraySort(groupUniqArray(Alias)),', ') AS ConnectionAlias FROM (
    SELECT any(ResourceId) AS Resource,any(ConnectionAlias) AS Alias FROM $PUBLICATIONS
    WHERE ContractId=$CONTRACT AND RecoveryStoreId=$STORE AND SourceName=$ANALYSES AND CollectedUntil>=greatest($FROM,{asof:DateTime64(9, 'UTC')}-INTERVAL $UNREAD_AFTER_DAYS DAY) AND CollectedUntil<={asof:DateTime64(9, 'UTC')}
    GROUP BY RangeId HAVING uniqExact((ResourceId,ConnectionAlias))=1
) GROUP BY Resource;

CREATE OR REPLACE VIEW $NMatches SQL SECURITY INVOKER AS
SELECT DISTINCT ResourceId FROM $NAnalysisReads(asof={asof:DateTime64(9, 'UTC')}) WHERE ConnectionAlias={resource:String} OR DatabaseName={resource:String};

$EPISODE_READS;

$EPISODE_ROWS;

$FINDING_ROWS;

$CHOSEN_FINDINGS;

$CHANGE_ROWS;

$INCIDENT_BATCHES;

$FINDING_BATCHES;

$CHANGE_BATCHES;

CREATE OR REPLACE VIEW $NCompleteness SQL SECURITY INVOKER AS
WITH Batches AS (
    SELECT RangeId,'incidents' AS Family,FoundRows FROM $NIncidentBatches(ranges={ranges:Array(String)},asof={asof:DateTime64(9, 'UTC')})
    UNION ALL SELECT RangeId,'findings' AS Family,FoundRows FROM $NFindingBatches(ranges={ranges:Array(String)},asof={asof:DateTime64(9, 'UTC')})
    UNION ALL SELECT RangeId,'changes' AS Family,FoundRows FROM $NChangeBatches(ranges={ranges:Array(String)},asof={asof:DateTime64(9, 'UTC')})
), Counts AS (
    SELECT RangeId,sumIf(FoundRows,Family='incidents') AS IncidentRows,sumIf(FoundRows,Family='findings') AS FindingRows,sumIf(FoundRows,Family='changes') AS ChangeRows
    FROM Batches GROUP BY RangeId
)
SELECT H.*,ifNull(C.IncidentRows,0)=JSONExtractUInt(H.Header,'counts','incidents') AND ifNull(C.FindingRows,0)=JSONExtractUInt(H.Header,'counts','findings') AND ifNull(C.ChangeRows,0)=JSONExtractUInt(H.Header,'counts','changes') AS OutputRowsComplete
FROM $NHeaders(ranges={ranges:Array(String)},asof={asof:DateTime64(9, 'UTC')}) AS H
ALL LEFT JOIN Counts AS C ON H.RangeId=C.RangeId;

$LATER_READS;

$LATER_BATCHES;

CREATE OR REPLACE VIEW $NIncompleteIncidents SQL SECURITY INVOKER AS
SELECT ResourceId,max(CollectedUntil) AS LastIncompleteAt FROM $NLaterReads(since={since:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})
ANY LEFT JOIN (SELECT RangeId,sum(FoundRows) AS IncidentRows FROM $NLaterBatches(since={since:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')}) GROUP BY RangeId) AS C USING (RangeId)
WHERE ifNull(C.IncidentRows,0)!=JSONExtractUInt(SourceDescription,'observation','data','counts','incidents') GROUP BY ResourceId;

CREATE OR REPLACE VIEW $NResources SQL SECURITY INVOKER AS
SELECT SourceId,LogicalSourceId,Engine,ConnectionAlias AS Alias,DatabaseName,toBool(isNotNull(DatabaseName)) AS DatabaseNameKnown,Environment,toBool(isNotNull(Environment)) AS EnvironmentKnown,CollectedFrom,CollectedUntil,
    JSONExtractRaw(SourceDescription,'partition') AS SourcePartition,JSONExtractString(Header,'observed_from') AS OriginalObservedFrom,JSONExtractString(Header,'observed_until') AS OriginalObservedUntil,
    JSONExtractString(Header,'rules_version') AS RulesVersion,JSONExtractRaw(Header,'analyzer') AS Analyzer,
    JSONExtractBool(Header,'input_read_complete') AS InputReadComplete,OutputRowsComplete,OutputCoverage,
    JSONExtractRaw(Header,'counts') AS Counts,JSONExtractRaw(Header,'context_issues') AS ContextIssues
FROM $NCompleteness(ranges=(SELECT groupArray(RangeId) FROM $NNewestAnalyses(asof={asof:DateTime64(9, 'UTC')}) WHERE IsNewest),asof={asof:DateTime64(9, 'UTC')});

CREATE OR REPLACE VIEW $NFirstArrivals SQL SECURITY INVOKER AS
SELECT RangeId,min(ArrivedAt) AS FirstArrivedAt FROM $PUBLICATIONS
WHERE ContractId=$CONTRACT AND RecoveryStoreId=$STORE AND SchemaDigest=$SCHEMA GROUP BY RangeId;

CREATE OR REPLACE VIEW $NAnalyses SQL SECURITY INVOKER AS
WITH Analyses AS (
    SELECT *,$IS_CONFIGURED AS ConfiguredRules FROM $NEpisodeRows(episodes={episodes:Array(UInt64)},asof={asof:DateTime64(9, 'UTC')})
    WHERE NOT {arrivals_only:UInt8} OR RangeId IN (
        SELECT RangeId FROM $NFirstArrivals WHERE RangeId IN (
            SELECT RangeId FROM CulpritIncidentsV1 WHERE $EPISODE_KEY IN {episodes:Array(UInt64)}
        ) AND FirstArrivedAt<={asof:DateTime64(9, 'UTC')}
    )
),
Ranked AS (SELECT *,rank() OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,Revision,RevisionId ORDER BY isNull(RecordedAt),$SHOWN_FIRST) AS AnalysisRank,
    first_value(AnalysisId) OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,Revision,RevisionId ORDER BY isNull(RecordedAt),$SHOWN_FIRST) AS ShownAnalysis FROM Analyses)
SELECT * EXCEPT (ShownAnalysis),
    uniqExactIf(AnalysisId,AnalysisId!=ShownAnalysis AND isNotNull(RecordedAt)) OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,Revision,RevisionId) AS OtherAnalyses,
    groupUniqArrayIf(RulesVersion,AnalysisId!=ShownAnalysis AND isNotNull(RecordedAt)) OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,Revision,RevisionId) AS OtherRulesVersions
FROM Ranked;

CREATE OR REPLACE VIEW $NConsistentOriginals SQL SECURITY INVOKER AS
WITH Originals AS (
    SELECT *,uniqExact((RevisionId,OriginalRecordedAt,Lifecycle,OriginalReference)) OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,Revision) AS OriginalVersions,
        max(Revision) OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion) AS HeadRevision,max(CollectedUntil) OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,Revision) AS LastShownAt,
        uniqExactIf((RevisionId,OriginalRecordedAt,Lifecycle,OriginalReference),Revision=toDecimal128(1,0)) OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion) AS FirstOriginalVersions,
        countIf(Revision=toDecimal128(1,0) AND RevisionId!='' AND isNotNull(OriginalRecordedAt) AND Lifecycle IN ($LIFECYCLES) AND OriginalReference!='' AND OriginalReference!='null' AND OriginalReference!='{}') OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion) AS FirstValidRows,
        anyIf(OriginalRecordedAt,Revision=toDecimal128(1,0)) OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion) AS FirstOriginalClock
    FROM $NAnalyses(episodes={episodes:Array(UInt64)},asof={asof:DateTime64(9, 'UTC')},arrivals_only={arrivals_only:UInt8})
)
SELECT * EXCEPT (OriginalVersions,FirstOriginalVersions,FirstValidRows,FirstOriginalClock),
    if(FirstOriginalVersions=1 AND FirstValidRows>0,FirstOriginalClock,NULL) AS FirstRecordedObservation
FROM Originals WHERE OriginalVersions=1
AND RevisionId!='' AND isNotNull(OriginalRecordedAt) AND Lifecycle IN ($LIFECYCLES) AND OriginalReference!='' AND OriginalReference!='null' AND OriginalReference!='{}';

CREATE OR REPLACE VIEW $NNewestStates SQL SECURITY INVOKER AS
SELECT ResourceId,EpisodeId,max((Revision,CollectedUntil,Lifecycle)) AS Newest,Newest.2 AS StateAt,Newest.3 AS State,max(CollectedUntil) AS LastNewsAt
FROM $NEpisodeRows(episodes={episodes:Array(UInt64)},asof={asof:DateTime64(9, 'UTC')}) GROUP BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion;

CREATE OR REPLACE VIEW $NHeadBasis SQL SECURITY INVOKER AS
WITH (SELECT groupArray((ResourceId,LastIncompleteAt)) FROM $NIncompleteIncidents(since={since:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})) AS Holes
SELECT * EXCEPT (HeadRevision,AnalysisRank,LastShownAt) FROM $NConsistentOriginals(episodes={episodes:Array(UInt64)},asof={asof:DateTime64(9, 'UTC')},arrivals_only=0)
WHERE Revision=HeadRevision AND AnalysisRank=1 AND isNotNull(RecordedAt) AND NOT arrayExists(hole -> hole.1=ResourceId AND hole.2>=LastShownAt,Holes);

CREATE OR REPLACE VIEW $NHeads SQL SECURITY INVOKER AS
WITH Bodies AS (SELECT *,uniqExact((AnalysisId,DetailSha256,InputReadComplete,OutputCoverage,OutputLimitations,FindingEvaluations,ChangeEvaluations,ContextIssues,OriginalObservedFrom,OriginalObservedUntil,InputReferences,AnalysisOrigin,Language)) OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion) AS BodyVersions
    FROM $NHeadBasis(episodes={episodes:Array(UInt64)},since={since:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')}))
SELECT * EXCEPT (BodyVersions) FROM Bodies WHERE BodyVersions=1
ORDER BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,RangeId,BatchId,RowOrdinal LIMIT 1 BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion;

CREATE OR REPLACE VIEW $NIncidentWindow SQL SECURITY INVOKER AS
WITH (SELECT groupUniqArray($EPISODE_KEY) FROM CulpritIncidentsV1 WHERE ContractId=$CONTRACT AND ((OriginalObservedFrom<{until:DateTime64(9, 'UTC')} AND OriginalObservedUntil>={from:DateTime64(9, 'UTC')})
 OR (OriginalIntervalFrom<{until:DateTime64(9, 'UTC')} AND OriginalIntervalUntil>={from:DateTime64(9, 'UTC')})
 OR (OriginalRecordedAt>={from:DateTime64(9, 'UTC')} AND OriginalRecordedAt<{until:DateTime64(9, 'UTC')}))) AS Episodes,
(SELECT minOrNull(StateAt) FROM $NNewestStates(episodes=Episodes,asof={asof:DateTime64(9, 'UTC')})) AS Since
SELECT ResourceId,ConnectionAlias,DatabaseName,toBool(isNotNull(DatabaseName)) AS DatabaseNameKnown,Environment,toBool(isNotNull(Environment)) AS EnvironmentKnown,Title,Lifecycle,GoesOnIn,nullIf(O.OtherAlias,'') AS GoesOnAt,Happened,EnrichmentStatus,VictimSummary,AttributionStatus,Participants,WaitEdges,SharedWaits,ResponsibleParts,Headline,toBool(isNotNull(Headline)) AS HeadlineKnown,Sql,toBool(isNotNull(Sql)) AS SqlKnown,SqlKind,toBool(isNotNull(SqlKind)) AS SqlKindKnown,QueryIds,PlanIds,Claims,Score,Waiting,Confidence,ConfidenceReasons,DeveloperAction,Verification,OriginalRecordedAt,OriginalObservedFrom,OriginalObservedUntil,OriginalIntervalFrom,OriginalIntervalUntil,OriginalScope,OriginalScopeId,OriginalSource,TargetId,EpisodeId,ControllerVersion,Revision,RevisionId,Details,RecordedAt AS InterpretationRecordedAt,RulesVersion,Analyzer,InputReadComplete,OutputCoverage,OutputLimitations,ContextIssues,ConfiguredRules,OtherAnalyses,OtherRulesVersions FROM $NHeads(episodes=Episodes,since=ifNull(Since,{asof:DateTime64(9, 'UTC')}),asof={asof:DateTime64(9, 'UTC')}) AS H
ANY LEFT JOIN (SELECT EpisodeId AS OtherId,any(ConnectionAlias) AS OtherAlias FROM CulpritIncidentsV1 WHERE ContractId=$CONTRACT AND EpisodeId IN (SELECT GoesOnIn FROM CulpritIncidentsV1 WHERE ContractId=$CONTRACT AND isNotNull(GoesOnIn)) GROUP BY OtherId) AS O ON H.GoesOnIn=O.OtherId
WHERE {from:DateTime64(9, 'UTC')}>=$FROM AND {from:DateTime64(9, 'UTC')}<{until:DateTime64(9, 'UTC')} AND {until:DateTime64(9, 'UTC')}<={asof:DateTime64(9, 'UTC')}
AND ((OriginalObservedFrom<{until:DateTime64(9, 'UTC')} AND OriginalObservedUntil>={from:DateTime64(9, 'UTC')})
 OR (OriginalIntervalFrom<{until:DateTime64(9, 'UTC')} AND OriginalIntervalUntil>={from:DateTime64(9, 'UTC')})
 OR (OriginalRecordedAt>={from:DateTime64(9, 'UTC')} AND OriginalRecordedAt<{until:DateTime64(9, 'UTC')}));

CREATE OR REPLACE VIEW $NIncidents SQL SECURITY INVOKER AS
WITH (SELECT groupArray(ResourceId) FROM $NMatches(resource={resource:String},asof={asof:DateTime64(9, 'UTC')})) AS Matches
SELECT * EXCEPT (ResourceId) FROM $NIncidentWindow(from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})
WHERE has(Matches,ResourceId) AND length(Matches)=1;


CREATE OR REPLACE VIEW $NHistoryWindow SQL SECURITY INVOKER AS
SELECT ResourceId,ConnectionAlias,DatabaseName,toBool(isNotNull(DatabaseName)) AS DatabaseNameKnown,Environment,toBool(isNotNull(Environment)) AS EnvironmentKnown,Title,Lifecycle,GoesOnIn,nullIf(O.OtherAlias,'') AS GoesOnAt,Happened,EnrichmentStatus,VictimSummary,AttributionStatus,Participants,WaitEdges,SharedWaits,ResponsibleParts,Headline,toBool(isNotNull(Headline)) AS HeadlineKnown,Sql,toBool(isNotNull(Sql)) AS SqlKnown,SqlKind,toBool(isNotNull(SqlKind)) AS SqlKindKnown,QueryIds,PlanIds,Claims,Score,Waiting,Confidence,ConfidenceReasons,DeveloperAction,Verification,OriginalRecordedAt,OriginalObservedFrom,OriginalObservedUntil,OriginalIntervalFrom,OriginalIntervalUntil,OriginalScope,OriginalScopeId,OriginalSource,TargetId,EpisodeId,ControllerVersion,Revision,RevisionId,Details,RecordedAt AS InterpretationRecordedAt,RulesVersion,Analyzer,InputReadComplete,OutputCoverage,OutputLimitations,ContextIssues,ConfiguredRules,OtherAnalyses,OtherRulesVersions FROM $NAnalyses(episodes=(SELECT groupUniqArray($EPISODE_KEY) FROM CulpritIncidentsV1 WHERE ContractId=$CONTRACT AND OriginalRecordedAt>={from:DateTime64(9, 'UTC')} AND OriginalRecordedAt<{until:DateTime64(9, 'UTC')}),asof={asof:DateTime64(9, 'UTC')},arrivals_only=0) AS H
ANY LEFT JOIN (SELECT EpisodeId AS OtherId,any(ConnectionAlias) AS OtherAlias FROM CulpritIncidentsV1 WHERE ContractId=$CONTRACT AND EpisodeId IN (SELECT GoesOnIn FROM CulpritIncidentsV1 WHERE ContractId=$CONTRACT AND isNotNull(GoesOnIn)) GROUP BY OtherId) AS O ON H.GoesOnIn=O.OtherId
WHERE {from:DateTime64(9, 'UTC')}>=$FROM AND {from:DateTime64(9, 'UTC')}<{until:DateTime64(9, 'UTC')} AND {until:DateTime64(9, 'UTC')}<={asof:DateTime64(9, 'UTC')} AND AnalysisRank=1 AND isNotNull(RecordedAt)
AND OriginalRecordedAt>={from:DateTime64(9, 'UTC')} AND OriginalRecordedAt<{until:DateTime64(9, 'UTC')};

CREATE OR REPLACE VIEW $NIncidentHistory SQL SECURITY INVOKER AS
WITH (SELECT groupArray(ResourceId) FROM $NMatches(resource={resource:String},asof={asof:DateTime64(9, 'UTC')})) AS Matches
SELECT * EXCEPT (ResourceId) FROM $NHistoryWindow(from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})
WHERE has(Matches,ResourceId) AND length(Matches)=1;

CREATE OR REPLACE VIEW $NOverruledFindings SQL SECURITY INVOKER AS
$OVERRULED_FINDINGS;

CREATE OR REPLACE VIEW $NCountingFindings SQL SECURITY INVOKER AS
SELECT *,$IS_CONFIGURED AS ConfiguredRules FROM $NFindingRows(asof={asof:DateTime64(9, 'UTC')}) WHERE (RangeId,CaseId) NOT IN (SELECT RangeId,CaseId FROM $NOverruledFindings(asof={asof:DateTime64(9, 'UTC')}));

CREATE OR REPLACE VIEW $NFindingWindow SQL SECURITY INVOKER AS
SELECT ResourceId,ConnectionAlias,DatabaseName,toBool(isNotNull(DatabaseName)) AS DatabaseNameKnown,Environment,toBool(isNotNull(Environment)) AS EnvironmentKnown,Title,Summary,CaseId,SubjectId,FindingId,CheckId,Severity,Actionability,Confidence,Subject,Impact,Metrics,Headline,toBool(isNotNull(Headline)) AS HeadlineKnown,Sql,toBool(isNotNull(Sql)) AS SqlKnown,SqlKind,toBool(isNotNull(SqlKind)) AS SqlKindKnown,QueryIds,PlanIds,AffectedQueries,Participants,ResponsibleParts,AttributionStatus,Claims,Score,Shares,SharesOverDay,ConfidenceReasons,Outlook,DeveloperAction,Verification,Caveats,Inactive,Guidance,OriginalObservedFrom,OriginalObservedUntil,SourceId,LogicalSourceId,Details,RecordedAt AS InterpretationRecordedAt,RulesVersion,Analyzer,FindingEvaluations,InputReadComplete,OutputCoverage,OutputLimitations,ContextIssues,ConfiguredRules FROM $NCountingFindings(asof={asof:DateTime64(9, 'UTC')})
WHERE {from:DateTime64(9, 'UTC')}>=$FROM AND {from:DateTime64(9, 'UTC')}<{until:DateTime64(9, 'UTC')} AND {until:DateTime64(9, 'UTC')}<={asof:DateTime64(9, 'UTC')}
AND OriginalObservedFrom<{until:DateTime64(9, 'UTC')} AND (OriginalObservedUntil>{from:DateTime64(9, 'UTC')} OR OriginalObservedFrom>={from:DateTime64(9, 'UTC')});

CREATE OR REPLACE VIEW $NFindingHistory SQL SECURITY INVOKER AS
WITH (SELECT groupArray(ResourceId) FROM $NMatches(resource={resource:String},asof={asof:DateTime64(9, 'UTC')})) AS Matches
SELECT * EXCEPT (ResourceId) FROM $NFindingWindow(from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})
WHERE has(Matches,ResourceId) AND length(Matches)=1;

CREATE OR REPLACE VIEW $NFindings SQL SECURITY INVOKER AS
SELECT * FROM $NFindingHistory(resource={resource:String},from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})
ORDER BY $JUDGED_LAST_FIRST LIMIT 1 BY CaseId;

CREATE OR REPLACE VIEW $NWarnings SQL SECURITY INVOKER AS
WITH (SELECT groupArray(ResourceId) FROM $NMatches(resource={resource:String},asof={asof:DateTime64(9, 'UTC')})) AS Matches,
Found AS (
    SELECT * FROM $NFindingHistory(resource={resource:String},from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})
    WHERE JSONExtractString(ifNull(Outlook,''),'kind')!='' AND NOT Inactive
),
Judged AS (
    SELECT arrayJoin(JSONExtract(ifNull(ConclusiveChecks,'[]'),'Array(String)')) AS JudgedCheck,max(ObservedUntil) AS LastJudgedAt FROM $NAnalysisReads(asof={asof:DateTime64(9, 'UTC')})
    WHERE has(Matches,ResourceId) AND length(Matches)=1 AND ObservedUntil>={from:DateTime64(9, 'UTC')} AND ObservedUntil<={until:DateTime64(9, 'UTC')}
    GROUP BY JudgedCheck
)
SELECT * EXCEPT (JudgedCheck,LastJudgedAt),min(OriginalObservedFrom) OVER (PARTITION BY CaseId) AS FoundSince,
    uniqExact(toDate(OriginalObservedFrom,'UTC')) OVER (PARTITION BY CaseId) AS FoundOnDays,toBool(ifNull(OriginalObservedUntil>=LastJudgedAt,1)) AS StillFound
FROM Found ANY LEFT JOIN Judged ON CheckId=JudgedCheck
ORDER BY $JUDGED_LAST_FIRST LIMIT 1 BY CaseId;

CREATE OR REPLACE VIEW $NWarningsDuring SQL SECURITY INVOKER AS
SELECT *,toBool(0) AS PublicationTimeKnown FROM $NWarnings(resource={resource:String},from={window_from:DateTime64(9, 'UTC')},until={window_until:DateTime64(9, 'UTC')},asof=now64(9,'UTC'));

CREATE OR REPLACE VIEW $NChangeWindow SQL SECURITY INVOKER AS
SELECT ResourceId,ConnectionAlias,DatabaseName,toBool(isNotNull(DatabaseName)) AS DatabaseNameKnown,Environment,toBool(isNotNull(Environment)) AS EnvironmentKnown,Title,Detail,toBool(isNotNull(Detail)) AS DetailKnown,ChangeId,ChangeKind,OriginalSource,Action,toBool(isNotNull(Action)) AS ActionKnown,ChangedAt,ChangedAfter,toBool(isNotNull(ChangedAfter)) AS ChangedAfterKnown,ChangedUntil,toBool(isNotNull(ChangedUntil)) AS ChangedUntilKnown,TableName,toBool(isNotNull(TableName)) AS TableNameKnown,ObjectName,toBool(isNotNull(ObjectName)) AS ObjectNameKnown,OriginalObservedFrom,OriginalObservedUntil,SourceId,LogicalSourceId,Details,RecordedAt AS InterpretationRecordedAt,RulesVersion,Analyzer,ChangeEvaluations,InputReadComplete,OutputCoverage,OutputLimitations,ContextIssues FROM $NChangeRows(asof={asof:DateTime64(9, 'UTC')})
WHERE {from:DateTime64(9, 'UTC')}>=$FROM AND {from:DateTime64(9, 'UTC')}<{until:DateTime64(9, 'UTC')} AND {until:DateTime64(9, 'UTC')}<={asof:DateTime64(9, 'UTC')} AND $IS_CONFIGURED
AND OriginalObservedFrom<{until:DateTime64(9, 'UTC')} AND (OriginalObservedUntil>{from:DateTime64(9, 'UTC')} OR OriginalObservedFrom>={from:DateTime64(9, 'UTC')});

CREATE OR REPLACE VIEW $NChanges SQL SECURITY INVOKER AS
WITH (SELECT groupArray(ResourceId) FROM $NMatches(resource={resource:String},asof={asof:DateTime64(9, 'UTC')})) AS Matches
SELECT * EXCEPT (ResourceId) FROM $NChangeWindow(from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})
WHERE has(Matches,ResourceId) AND length(Matches)=1;


CREATE OR REPLACE VIEW $NNewPublications SQL SECURITY INVOKER AS
SELECT * FROM $NFirstArrivals WHERE RangeId IN (
    SELECT RangeId FROM $PUBLICATIONS WHERE ContractId=$CONTRACT AND RecoveryStoreId=$STORE AND SchemaDigest=$SCHEMA AND ArrivedAt>={from:DateTime64(9, 'UTC')} AND ArrivedAt<{until:DateTime64(9, 'UTC')}
        AND {from:DateTime64(9, 'UTC')}>=$FROM AND {from:DateTime64(9, 'UTC')}<{until:DateTime64(9, 'UTC')} AND {until:DateTime64(9, 'UTC')}<={asof:DateTime64(9, 'UTC')}
) AND FirstArrivedAt>={from:DateTime64(9, 'UTC')};

CREATE OR REPLACE VIEW $NNewIncidentWindow SQL SECURITY INVOKER AS
WITH (
    SELECT groupUniqArray($EPISODE_KEY) FROM CulpritIncidentsV1 WHERE (Revision=toDecimal128(1,0) OR Lifecycle IN ($MOMENTARY)) AND RangeId IN (SELECT RangeId FROM $NNewPublications(from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')}))
) AS Arrived,
Copies AS (
    SELECT ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,RangeId,Lifecycle IN ($MOMENTARY) AS IsMoment,parseDateTime64BestEffort(NativeLastSeenAt,9,'UTC') AS HappenedAt FROM $NEpisodeRows(episodes=Arrived,asof={asof:DateTime64(9, 'UTC')})
    WHERE Revision=toDecimal128(1,0) OR IsMoment
), New AS (
    SELECT C.ResourceId AS NewResource,C.TargetId AS NewTarget,C.OriginalScopeId AS NewScope,C.OriginalSource AS NewSource,C.EpisodeId AS NewEpisode,C.ControllerVersion AS NewController,min(A.FirstArrivedAt) AS ArrivedAt
    FROM Copies AS C ALL INNER JOIN (SELECT * FROM $NFirstArrivals WHERE RangeId IN (SELECT RangeId FROM CulpritIncidentsV1 WHERE $EPISODE_KEY IN (SELECT arrayJoin(Arrived)))) AS A ON C.RangeId=A.RangeId WHERE NOT C.IsMoment OR C.HappenedAt>=A.FirstArrivedAt-INTERVAL $NEWS_HOURS HOUR
    GROUP BY NewResource,NewTarget,NewScope,NewSource,NewEpisode,NewController HAVING ArrivedAt>={from:DateTime64(9, 'UTC')} AND ArrivedAt<{until:DateTime64(9, 'UTC')}
), Shown AS (
    SELECT * FROM $NConsistentOriginals(episodes=Arrived,asof={asof:DateTime64(9, 'UTC')},arrivals_only=1) WHERE AnalysisRank=1 AND isNotNull(RecordedAt) AND isNotNull(FirstRecordedObservation)
    ORDER BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,Revision DESC,RangeId,BatchId,RowOrdinal LIMIT 1 BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion

)
SELECT H.ResourceId AS ResourceId,H.EpisodeId AS EpisodeId,H.CaseId AS CaseId,H.ControllerVersion AS ControllerVersion,H.OriginalScopeId AS OriginalScopeId,H.OriginalSource AS OriginalSource,H.TargetId AS TargetId,B.ArrivedAt AS ArrivedAt,H.FirstRecordedObservation AS FirstRecordedObservation,
    toBool(H.Lifecycle NOT IN ($ENDED)) AS IsOpen,parseDateTime64BestEffort(H.NativeFirstSeenAt,9,'UTC') AS SeenFrom,parseDateTime64BestEffort(H.NativeLastSeenAt,9,'UTC') AS SeenUntil,
    H.ConnectionAlias AS ConnectionAlias,H.DatabaseName AS DatabaseName,H.Title AS Title,H.Lifecycle AS Lifecycle,H.Happened AS Happened,H.EnrichmentStatus AS EnrichmentStatus,H.VictimSummary AS VictimSummary,H.AttributionStatus AS AttributionStatus,H.Participants AS Participants,H.WaitEdges AS WaitEdges,H.SharedWaits AS SharedWaits,H.ResponsibleParts AS ResponsibleParts,
    H.Headline AS Headline,toBool(isNotNull(H.Headline)) AS HeadlineKnown,H.Sql AS Sql,toBool(isNotNull(H.Sql)) AS SqlKnown,H.SqlKind AS SqlKind,toBool(isNotNull(H.SqlKind)) AS SqlKindKnown,H.QueryIds AS QueryIds,H.PlanIds AS PlanIds,H.Claims AS Claims,H.Score AS Score,H.Waiting AS Waiting,H.Confidence AS Confidence,H.ConfidenceReasons AS ConfidenceReasons,H.DeveloperAction AS DeveloperAction,H.Verification AS Verification,
    H.OriginalRecordedAt AS OriginalRecordedAt,H.OriginalObservedFrom AS OriginalObservedFrom,H.OriginalObservedUntil AS OriginalObservedUntil,H.OriginalIntervalFrom AS OriginalIntervalFrom,H.OriginalIntervalUntil AS OriginalIntervalUntil,H.Revision AS Revision,H.RevisionId AS RevisionId,H.RecordedAt AS InterpretationRecordedAt,H.OutputLimitations AS OutputLimitations,H.ContextIssues AS ContextIssues,H.ConfiguredRules AS ConfiguredRules,H.OtherAnalyses AS OtherAnalyses,H.OtherRulesVersions AS OtherRulesVersions
FROM Shown AS H ALL INNER JOIN New AS B ON H.ResourceId=B.NewResource AND H.TargetId=B.NewTarget AND H.OriginalScopeId=B.NewScope AND H.OriginalSource=B.NewSource AND H.EpisodeId=B.NewEpisode AND H.ControllerVersion=B.NewController
WHERE isNull(H.GoesOnIn);

CREATE OR REPLACE VIEW $NHeldBackIncidents SQL SECURITY INVOKER AS
WITH (
    SELECT groupUniqArray($EPISODE_KEY) FROM CulpritIncidentsV1 WHERE ContractId=$CONTRACT AND OriginalRecordedAt>={from:DateTime64(9, 'UTC')}
) AS News,
Firsts AS (
    SELECT *,Revision=toDecimal128(1,0) AND RevisionId!='' AND isNotNull(OriginalRecordedAt) AND Lifecycle IN ($LIFECYCLES) AND OriginalReference NOT IN ('','null','{}') AS IsFirst,
        first_value(Title) OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion ORDER BY Revision ASC,RecordedAt ASC NULLS LAST,AnalysisId ASC,RangeId ASC,RowOrdinal ASC) AS EarliestTitle,
        first_value(ConnectionAlias) OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion ORDER BY Revision DESC,RecordedAt DESC NULLS FIRST,AnalysisId DESC,RangeId DESC,RowOrdinal DESC) AS NewestAlias
    FROM $NEpisodeRows(episodes=News,asof={asof:DateTime64(9, 'UTC')})
)
SELECT ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,any(NewestAlias) AS ConnectionAlias,any(EarliestTitle) AS Incident,
    if(countIf(F.Revision=toDecimal128(1,0))=0,'first-revision-missing','first-revision-unclear') AS Reason,max(OriginalRecordedAt) AS LastRecordedAt
FROM Firsts AS F GROUP BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion
HAVING LastRecordedAt>={from:DateTime64(9, 'UTC')} AND (countIf(IsFirst)=0 OR uniqExactIf((RevisionId,OriginalRecordedAt,Lifecycle,OriginalReference),Revision=toDecimal128(1,0))>1);

CREATE OR REPLACE VIEW $NNewIncidents SQL SECURITY INVOKER AS
WITH (SELECT groupArray(ResourceId) FROM $NMatches(resource={resource:String},asof={asof:DateTime64(9, 'UTC')})) AS Matches,
Ranked AS (
    SELECT row_number() OVER (ORDER BY $WORST_FIRST) AS Rank,count() OVER () AS Cases,* EXCEPT (Kind) FROM (SELECT *,'incident' AS Kind FROM $NNewIncidentWindow(from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')}))
    WHERE has(Matches,ResourceId) AND length(Matches)=1
)
SELECT * EXCEPT (ResourceId) FROM Ranked WHERE Rank<=$MOST_NEW ORDER BY Rank;


CREATE OR REPLACE VIEW $NPossiblyOpen SQL SECURITY INVOKER AS
SELECT DISTINCT $EPISODE_KEY AS EpisodeKey FROM (
    SELECT EpisodeId,max((Revision,CollectedUntil,Lifecycle)).3 AS State,max(CollectedUntil) AS LastNewsAt FROM CulpritIncidentsV1
    WHERE ContractId=$CONTRACT AND CollectedUntil>=$FROM AND CollectedUntil<={asof:DateTime64(9, 'UTC')}
    GROUP BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion
) WHERE State NOT IN ($ENDED) OR LastNewsAt>={asof:DateTime64(9, 'UTC')}-INTERVAL $UNREAD_AFTER_DAYS DAY;

CREATE OR REPLACE VIEW $NOpenEpisodes SQL SECURITY INVOKER AS
WITH (SELECT groupArray(EpisodeKey) FROM $NPossiblyOpen(asof={asof:DateTime64(9, 'UTC')})) AS Episodes
SELECT ResourceId,EpisodeId,StateAt,LastNewsAt,LastNewsAt>={asof:DateTime64(9, 'UTC')}-INTERVAL $UNREAD_AFTER_DAYS DAY AS IsFollowed
FROM $NNewestStates(episodes=Episodes,asof={asof:DateTime64(9, 'UTC')}) WHERE State NOT IN ($ENDED);

CREATE OR REPLACE VIEW $NIncidentCounts SQL SECURITY INVOKER AS
WITH (SELECT groupArray((ResourceId,$EPISODE_KEY,LastNewsAt,IsFollowed,StateAt)) FROM $NOpenEpisodes(asof={asof:DateTime64(9, 'UTC')})) AS Open,
(SELECT groupUniqArray(Said.2) FROM (SELECT arrayJoin(Open) AS Said) WHERE Said.4) AS Followed,
(SELECT minOrNull(Said.5) FROM (SELECT arrayJoin(Open) AS Said) WHERE Said.4) AS Since,
Stored AS (
    SELECT Said.1 AS ResourceId,countIf(Said.4) AS OpenIncidents,countIf(NOT Said.4) AS WithoutNews,minIf(Said.3,NOT Said.4) AS OldestNewsAt FROM (SELECT arrayJoin(Open) AS Said) GROUP BY ResourceId
), Shown AS (
    SELECT ResourceId,count() AS Heads,countIf(Lifecycle='active') AS Active,countIf(Lifecycle='uncertain') AS Uncertain,countIf(isNull(FirstRecordedObservation)) AS UnavailableFirst
    FROM $NHeads(episodes=Followed,since=ifNull(Since,{asof:DateTime64(9, 'UTC')}),asof={asof:DateTime64(9, 'UTC')}) GROUP BY ResourceId
)
SELECT ResourceId,Active,Uncertain,OpenIncidents-least(Heads,OpenIncidents) AS Unselected,UnavailableFirst,WithoutNews,if(WithoutNews>0,OldestNewsAt,NULL) AS OldestNewsAt
FROM Stored ALL LEFT JOIN Shown USING (ResourceId);

CREATE OR REPLACE VIEW $NStatusRows SQL SECURITY INVOKER AS
WITH (SELECT groupArray((RangeId,IsNewest,IsNewestOfSource,ChangesJudgedAt)) FROM $NNewestAnalyses(asof={asof:DateTime64(9, 'UTC')})) AS Newest,
(SELECT groupArray(Said.1) FROM (SELECT arrayJoin(Newest) AS Said)) AS NewestRanges,
Databases AS (
    SELECT ResourceId AS Database,anyIf(State,SourceName=$ANALYSES) AS AnalysesState,
        groupArrayIf((SourceId,SourceName,LateAfterSeconds,State='stale'),SourceName NOT IN ($LOCAL_SOURCES) AND State IN ('observed-acquisition','stale')) AS ExpectedSources
    FROM $NSourceStates(asof={asof:DateTime64(9, 'UTC')},max_age_seconds={max_age_seconds:UInt32}) WHERE IsRegular GROUP BY Database
), Analyses AS (
    SELECT H.*,D.AnalysesState AS AnalysesState,D.ExpectedSources AS ExpectedSources,
        dateDiff('second',H.JudgedReadUntil,{asof:DateTime64(9, 'UTC')})<=arrayFirst(source->source.1=H.JudgedSourceId,D.ExpectedSources).3 AS IsInTime,
        H.OutputRowsComplete AND JSONExtractBool(H.Header,'input_read_complete') AND JSONExtractString(H.OutputCoverage,'findings','state')!='context-unavailable' AS IsWhole,
        N.IsNewest AS IsNewest,N.IsNewestOfSource AS IsNewestOfSource,N.ChangesJudgedAt AS ChangesJudgedAt
    FROM $NCompleteness(ranges=NewestRanges,asof={asof:DateTime64(9, 'UTC')}) AS H
    ALL INNER JOIN (SELECT Said.1 AS NewestRange,Said.2 AS IsNewest,Said.3 AS IsNewestOfSource,Said.4 AS ChangesJudgedAt FROM (SELECT arrayJoin(Newest) AS Said)) AS N ON H.RangeId=N.NewestRange ALL INNER JOIN Databases AS D ON H.ResourceId=D.Database
), Judged AS (
    SELECT *,groupUniqArrayIf(JudgedSourceId,IsNewestOfSource AND ifNull(IsInTime,0)) OVER (PARTITION BY ResourceId) AS InTime,
        groupUniqArrayIf(JudgedSourceId,IsNewestOfSource AND ifNull(IsInTime,0) AND IsWhole) OVER (PARTITION BY ResourceId) AS Whole
    FROM Analyses WHERE IsNewest OR (IsNewestOfSource AND ifNull(IsInTime,0))
), Headers AS (
    SELECT *,arraySort(arrayDistinct(arrayMap(source->source.2,arrayFilter(source->source.4,ExpectedSources)))) AS LateSources,
        arraySort(arrayDistinct(arrayMap(source->source.2,arrayFilter(source->NOT source.4 AND NOT has(Whole,source.1),ExpectedSources)))) AS UnjudgedSources
    FROM Judged WHERE IsNewest
)
SELECT ResourceId,LogicalSourceId,multiIf(AnalysesState='invalid-max-age','invalid-max-age',isNull(JudgedReadUntil),'unknown-clock',JudgedReadUntil>{asof:DateTime64(9, 'UTC')},'clock-boundary',AnalysesState!='observed-acquisition',AnalysesState,notEmpty(ExpectedSources) AND empty(InTime),'stale',
    NOT ($HEADER_ANALYZER_MATCH) OR JSONExtractString(Header,'rules_version')!=$RULES,'rules-unavailable',NOT OutputRowsComplete,'incomplete-output',notEmpty(LateSources) OR notEmpty(UnjudgedSources) OR NOT JSONExtractBool(Header,'input_read_complete'),'partial',ifNull(I.Unselected,0)>0,'head-interpretation-unavailable',ifNull(I.UnavailableFirst,0)>0,'first-observation-unavailable','observed') AS State,
    ConnectionAlias AS Alias,DatabaseName,SourceId,CollectedFrom,CollectedUntil,JSONExtractString(Header,'observed_from') AS OriginalObservedFrom,JSONExtractString(Header,'observed_until') AS OriginalObservedUntil,
    JSONExtractBool(Header,'input_read_complete') AS InputReadComplete,OutputRowsComplete,OutputCoverage,
    JSONExtractRaw(Header,'counts') AS Counts,JSONExtractRaw(Header,'context_issues') AS ContextIssues,ifNull(I.Unselected,0) AS UnselectedIncidentHeads,ifNull(I.UnavailableFirst,0) AS UnavailableFirstObservations,'unknown' AS NativeHistoryCoverage,parseDateTime64BestEffortOrNull(JSONExtractString(Header,'recorded_at'),9,'UTC') AS InterpretationRecordedAt,
    LateSources,UnjudgedSources,ChangesJudgedAt,ifNull(I.Active,0) AS ActiveIncidents,ifNull(I.Uncertain,0) AS UncertainIncidents,ifNull(I.WithoutNews,0) AS IncidentsWithoutNews,I.OldestNewsAt AS OldestNewsAt
FROM Headers ALL LEFT JOIN $NIncidentCounts(asof={asof:DateTime64(9, 'UTC')}) AS I USING (ResourceId);

CREATE OR REPLACE VIEW $NStatus SQL SECURITY INVOKER AS
WITH (SELECT groupArray(ResourceId) FROM $NMatches(resource={resource:String},asof={asof:DateTime64(9, 'UTC')})) AS Matches,
StatusRows AS (
    SELECT false AS IsPlaceholder,* EXCEPT (ResourceId,LogicalSourceId) FROM $NStatusRows(asof={asof:DateTime64(9, 'UTC')},max_age_seconds={max_age_seconds:UInt32}) WHERE has(Matches,ResourceId) AND length(Matches)=1
    UNION ALL SELECT true AS IsPlaceholder,multiIf(length(Matches)=0,'unknown-label',length(Matches)!=1,'ambiguous-label','no-published-analysis') AS State,
    {resource:String} AS Alias,'' AS DatabaseName,'' AS SourceId,NULL AS CollectedFrom,NULL AS CollectedUntil,'' AS OriginalObservedFrom,'' AS OriginalObservedUntil,
    false AS InputReadComplete,false AS OutputRowsComplete,'null' AS OutputCoverage,'null' AS Counts,'[]' AS ContextIssues,0 AS UnselectedIncidentHeads,0 AS UnavailableFirstObservations,'unknown' AS NativeHistoryCoverage,NULL AS InterpretationRecordedAt,emptyArrayString() AS LateSources,emptyArrayString() AS UnjudgedSources,NULL AS ChangesJudgedAt,0 AS ActiveIncidents,0 AS UncertainIncidents,0 AS IncidentsWithoutNews,NULL AS OldestNewsAt
), Counted AS (SELECT *,count() OVER () AS AllRows FROM StatusRows)
SELECT * EXCEPT (IsPlaceholder,AllRows) FROM Counted WHERE NOT IsPlaceholder OR AllRows=1;


CREATE OR REPLACE VIEW $NIncidentsDuring SQL SECURITY INVOKER AS
SELECT *,toBool(0) AS PublicationTimeKnown FROM $NIncidents(resource={resource:String},from={window_from:DateTime64(9, 'UTC')},until={window_until:DateTime64(9, 'UTC')},asof=now64(9,'UTC'));

CREATE OR REPLACE VIEW $NFindingsDuring SQL SECURITY INVOKER AS
SELECT *,toBool(0) AS PublicationTimeKnown FROM $NFindings(resource={resource:String},from={window_from:DateTime64(9, 'UTC')},until={window_until:DateTime64(9, 'UTC')},asof=now64(9,'UTC'));

CREATE OR REPLACE VIEW $NChangesDuring SQL SECURITY INVOKER AS
SELECT *,toBool(0) AS PublicationTimeKnown FROM $NChanges(resource={resource:String},from={window_from:DateTime64(9, 'UTC')},until={window_until:DateTime64(9, 'UTC')},asof=now64(9,'UTC'));

CREATE OR REPLACE VIEW $NRecordedIncidentAlertsDuring SQL SECURITY INVOKER AS
SELECT *,toBool(1) AS PublicationTimeKnown FROM $NNewIncidents(resource={resource:String},from={window_from:DateTime64(9, 'UTC')},until={window_until:DateTime64(9, 'UTC')},asof=now64(9,'UTC'));

CREATE OR REPLACE VIEW $NNewFindings SQL SECURITY INVOKER AS
WITH (SELECT groupArray(ResourceId) FROM $NMatches(resource={resource:String},asof={asof:DateTime64(9, 'UTC')})) AS Matches,
Arrived AS (SELECT * FROM $NNewPublications(from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})),
AlertReads AS (
    SELECT * FROM $NAnalysisReads(asof={asof:DateTime64(9, 'UTC')})
    WHERE RangeId IN (
        SELECT RangeId FROM $PUBLICATIONS
        WHERE ContractId=$CONTRACT AND RecoveryStoreId=$STORE AND SchemaDigest=$SCHEMA AND SourceName=$ANALYSES
            AND ArrivedAt<{until:DateTime64(9, 'UTC')} AND JudgedReadUntil>={from:DateTime64(9, 'UTC')}-INTERVAL $NEWS_HOURS HOUR
            AND has(Matches,ResourceId) AND length(Matches)=1
    )
),
Overruled AS (
$OVERRULED_ALERT_FINDINGS
),
Found AS (
    SELECT F.*,$IS_CONFIGURED AS ConfiguredRules,A.FirstArrivedAt AS ArrivedAt FROM $NFindingRows(asof={asof:DateTime64(9, 'UTC')}) AS F ALL INNER JOIN Arrived AS A ON F.RangeId=A.RangeId
    WHERE F.RangeId IN (SELECT RangeId FROM Arrived) AND has(Matches,F.ResourceId) AND length(Matches)=1 AND $IS_SERIOUS AND F.JudgedReadUntil>=A.FirstArrivedAt-INTERVAL $NEWS_HOURS HOUR
        AND (F.RangeId,F.CaseId) NOT IN (SELECT RangeId,CaseId FROM Overruled)
), (
    SELECT (groupUniqArray((ResourceId,CaseId)),min(JudgedReadUntil)-INTERVAL $NEWS_HOURS HOUR) FROM CulpritFindingsV1
    WHERE RangeId IN (SELECT RangeId FROM Arrived) AND has(Matches,ResourceId) AND length(Matches)=1 AND $IS_SERIOUS AND JudgedReadUntil>={from:DateTime64(9, 'UTC')}-INTERVAL $NEWS_HOURS HOUR
) AS ArrivedCases,
CaseRanges AS (SELECT RangeId FROM CulpritFindingsV1 WHERE has(ArrivedCases.1,(ResourceId,CaseId)) AND $IS_SERIOUS AND CollectedUntil>=ArrivedCases.2),
Copies AS (
    SELECT ResourceId,CaseId,Severity,RangeId,if(JudgedReadUntil=toDateTime64(0,9,'UTC'),CollectedUntil,JudgedReadUntil) AS JudgedAt
    FROM $NChosenFindings(ranges=(SELECT groupUniqArray(RangeId) FROM CaseRanges),asof={asof:DateTime64(9, 'UTC')})
    WHERE has(ArrivedCases.1,(ResourceId,CaseId)) AND $IS_SERIOUS
),
Told AS (
    SELECT C.ResourceId AS ToldResource,C.CaseId AS ToldCase,groupUniqArray((indexOf([$SEVERITIES],C.Severity),C.JudgedAt)) AS ToldAs
    FROM Copies AS C ALL INNER JOIN (SELECT * FROM $NFirstArrivals WHERE RangeId IN (SELECT RangeId FROM CaseRanges)) AS A ON C.RangeId=A.RangeId WHERE A.FirstArrivedAt<{from:DateTime64(9, 'UTC')} AND C.JudgedAt>=A.FirstArrivedAt-INTERVAL $NEWS_HOURS HOUR GROUP BY ToldResource,ToldCase
)
SELECT ResourceId,ArrivedAt,ConnectionAlias,DatabaseName,toBool(isNotNull(DatabaseName)) AS DatabaseNameKnown,Environment,toBool(isNotNull(Environment)) AS EnvironmentKnown,Title,Summary,CaseId,SubjectId,FindingId,CheckId,Severity,Actionability,Confidence,Subject,Impact,Metrics,Headline,toBool(isNotNull(Headline)) AS HeadlineKnown,Sql,toBool(isNotNull(Sql)) AS SqlKnown,SqlKind,toBool(isNotNull(SqlKind)) AS SqlKindKnown,QueryIds,PlanIds,AffectedQueries,Participants,ResponsibleParts,AttributionStatus,Claims,Score,Shares,SharesOverDay,ConfidenceReasons,Outlook,DeveloperAction,Verification,Caveats,Guidance,
    OriginalObservedFrom,OriginalObservedUntil,SourceId,LogicalSourceId,Details,RecordedAt AS InterpretationRecordedAt,RulesVersion,Analyzer,ConfiguredRules,FindingEvaluations,OutputCoverage,OutputLimitations,ContextIssues,
    toDecimal128(0,0) AS Revision,OriginalObservedUntil AS EndedAt,AnalysisId,RangeId,RowOrdinal
FROM Found AS F ANY LEFT JOIN Told AS T ON F.ResourceId=T.ToldResource AND F.CaseId=T.ToldCase
WHERE NOT arrayExists(told->told.1>=indexOf([$SEVERITIES],Severity) AND told.2>=JudgedReadUntil-INTERVAL $NEWS_HOURS HOUR,T.ToldAs);

CREATE OR REPLACE VIEW $NNewHighFindings SQL SECURITY INVOKER AS
WITH Ranked AS (
    SELECT row_number() OVER (ORDER BY $WORST_FIRST) AS Rank,count() OVER () AS Cases,* EXCEPT (Kind,SeenUntil) FROM (
        SELECT * EXCEPT (Revision,EndedAt,AnalysisId,RangeId,RowOrdinal),'finding' AS Kind,EndedAt AS SeenUntil FROM $NNewFindings(resource={resource:String},from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})
        WHERE Severity='high'
        ORDER BY $NEWEST_FIRST LIMIT 1 BY CaseId
    )
)
SELECT * EXCEPT (ResourceId) FROM Ranked WHERE Rank<=$MOST_NEW ORDER BY Rank;

CREATE OR REPLACE VIEW $NNewHighFindingsDuring SQL SECURITY INVOKER AS
SELECT *,toBool(1) AS PublicationTimeKnown FROM $NNewHighFindings(resource={resource:String},from={window_from:DateTime64(9, 'UTC')},until={window_until:DateTime64(9, 'UTC')},asof=now64(9,'UTC'));

CREATE OR REPLACE VIEW $NNewRegressions SQL SECURITY INVOKER AS
WITH Ranked AS (
    SELECT row_number() OVER (ORDER BY $WORST_FIRST) AS Rank,count() OVER () AS Cases,* EXCEPT (Kind,SeenUntil) FROM (
        SELECT * EXCEPT (Revision,EndedAt,AnalysisId,RangeId,RowOrdinal),'finding' AS Kind,EndedAt AS SeenUntil FROM $NNewFindings(resource={resource:String},from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})
        WHERE CheckId IN ($REGRESSION_CHECKS)
        ORDER BY $NEWEST_FIRST LIMIT 1 BY CaseId
    )
), Shown AS (SELECT * FROM Ranked WHERE Rank<=$MOST_NEW),
Marks AS (
    SELECT S.FindingId AS MarkedFinding,groupUniqArray(8)(concat(C.ChangeKind,': ',C.Title)) AS ProximityMarks
    FROM Shown AS S INNER JOIN $NChangeRows(asof={asof:DateTime64(9, 'UTC')}) AS C ON S.ResourceId=C.ResourceId
    WHERE C.ChangeKind IN ('mark','index','setting','code','version') AND C.OriginalObservedFrom<=S.OriginalObservedUntil AND C.OriginalObservedUntil>=S.OriginalObservedFrom
    GROUP BY MarkedFinding
)
SELECT S.* EXCEPT (ResourceId),ifNull(M.ProximityMarks,emptyArrayString()) AS ProximityMarks,toBool(0) AS ProximityProof
FROM Shown AS S ANY LEFT JOIN Marks AS M ON S.FindingId=M.MarkedFinding ORDER BY Rank;

CREATE OR REPLACE VIEW $NNewRegressionsDuring SQL SECURITY INVOKER AS
SELECT *,toBool(1) AS PublicationTimeKnown FROM $NNewRegressions(resource={resource:String},from={window_from:DateTime64(9, 'UTC')},until={window_until:DateTime64(9, 'UTC')},asof=now64(9,'UTC'));

CREATE OR REPLACE VIEW $NStatusNow SQL SECURITY INVOKER AS
SELECT *,toBool(0) AS PublicationTimeKnown FROM $NStatus(resource={resource:String},asof=now64(9,'UTC'),max_age_seconds={max_age_seconds:UInt32});

CREATE OR REPLACE VIEW $NDeadlockWindow SQL SECURITY INVOKER AS
SELECT ResourceId,ResourceKind,SourceId,LogicalSourceId,EventPosition,EventAt,Pattern,ProcessCount,ResourceCount,VictimCount,DetailState,Details,CollectedFrom,CollectedUntil
FROM CulpritDeadlocksV1NamespaceRows(contract=$CONTRACT,store=$STORE,captured_from=$FROM,asof={asof:DateTime64(9, 'UTC')})
WHERE {from:DateTime64(9, 'UTC')}>=$FROM AND {from:DateTime64(9, 'UTC')}<{until:DateTime64(9, 'UTC')} AND {until:DateTime64(9, 'UTC')}<={asof:DateTime64(9, 'UTC')} AND EventAt>={from:DateTime64(9, 'UTC')} AND EventAt<{until:DateTime64(9, 'UTC')};

$CHOSEN_DEADLOCKS;

CREATE OR REPLACE VIEW $NNewDeadlocks SQL SECURITY INVOKER AS
WITH (
    SELECT groupUniqArray((ResourceId,SourceId,EventPosition,EventAt)) FROM CulpritDeadlocksV1 WHERE RangeId IN (SELECT RangeId FROM $NNewPublications(from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')}))
) AS Arrived,
Copies AS (
    SELECT * FROM $NChosenDeadlocks(ranges=(SELECT groupUniqArray(RangeId) FROM CulpritDeadlocksV1 WHERE has(Arrived,(ResourceId,SourceId,EventPosition,EventAt))),asof={asof:DateTime64(9, 'UTC')}) WHERE has(Arrived,(ResourceId,SourceId,EventPosition,EventAt))
), New AS (
    SELECT C.ResourceId AS NewResource,C.SourceId AS NewSource,C.EventPosition AS NewPosition,C.EventAt AS NewAt,min(A.FirstArrivedAt) AS ArrivedAt
    FROM Copies AS C ALL INNER JOIN (SELECT * FROM $NFirstArrivals WHERE RangeId IN (SELECT RangeId FROM Copies)) AS A ON C.RangeId=A.RangeId
    GROUP BY NewResource,NewSource,NewPosition,NewAt HAVING ArrivedAt>={from:DateTime64(9, 'UTC')} AND ArrivedAt<{until:DateTime64(9, 'UTC')} AND NewAt>=ArrivedAt-INTERVAL $NEWS_HOURS HOUR
)
SELECT D.ResourceId AS ResourceId,D.SourceId AS SourceId,D.EventPosition AS EventPosition,D.EventAt AS EventAt,N.ArrivedAt AS ArrivedAt,D.Pattern AS Pattern,D.ProcessCount AS ProcessCount,D.VictimCount AS VictimCount
FROM Copies AS D ALL INNER JOIN New AS N ON D.ResourceId=N.NewResource AND D.SourceId=N.NewSource AND D.EventPosition=N.NewPosition AND D.EventAt=N.NewAt
ORDER BY D.CollectedUntil DESC,D.RangeId LIMIT 1 BY D.ResourceId,D.SourceId,D.EventPosition,D.EventAt;

CREATE OR REPLACE VIEW $NDeadlocksDuring SQL SECURITY INVOKER AS
WITH (SELECT groupArray(ResourceId) FROM $NMatches(resource={resource:String},asof=now64(9,'UTC'))) AS Matches
SELECT * FROM $NDeadlockWindow(from={window_from:DateTime64(9, 'UTC')},until={window_until:DateTime64(9, 'UTC')},asof=now64(9,'UTC')) WHERE has(Matches,ResourceId) AND length(Matches)=1;

$NEWEST_READS;

CREATE OR REPLACE VIEW $NCollectionStatus SQL SECURITY INVOKER AS
WITH States AS (SELECT * FROM $NSourceStates(asof={asof:DateTime64(9, 'UTC')},max_age_seconds={max_age_seconds:UInt32}) WHERE SourceName NOT IN ($LOCAL_SOURCES)),
Names AS (SELECT ResourceId,groupUniqArray(16)(ConnectionAlias) AS RetainedAliases FROM $NAnalysisReads(asof={asof:DateTime64(9, 'UTC')}) GROUP BY ResourceId)
SELECT R.ResourceId AS ResourceId,R.ResourceKind AS ResourceKind,R.SourceId AS SourceId,R.LogicalSourceId AS LogicalSourceId,R.SourceName AS SourceName,R.Engine AS Engine,N.RetainedAliases AS RetainedAliases,R.CollectedFrom AS CollectedFrom,R.CollectedUntil AS CollectedUntil,
    R.IntervalFrom AS NativeIntervalFrom,R.IntervalUntil AS NativeIntervalUntil,R.ObservedFrom AS NativeObservedFrom,R.ObservedUntil AS NativeObservedUntil,R.SourceContinuity AS SourceContinuity,R.ReferenceCoverage AS ReferenceCoverage,
    JSONExtractRaw(R.SourceDescription,'observation') AS SourceCoverage,S.State AS State,S.UsualSeconds AS UsualSeconds,S.LateAfterSeconds AS LateAfterSeconds,
    false AS ConfiguredFleetKnown,false AS PublicationTimeKnown
FROM $NNewestReads(asof={asof:DateTime64(9, 'UTC')}) AS R
ALL INNER JOIN States AS S ON R.ResourceId=S.ResourceId AND R.LogicalSourceId=S.LogicalSourceId AND R.CollectedUntil=S.LastReadAt AND (ifNull(R.InvestigationContext,'null')='null')=S.IsRegular
ALL LEFT JOIN Names AS N ON R.ResourceId=N.ResourceId;

CREATE OR REPLACE VIEW $NFleetSummary SQL SECURITY INVOKER AS
WITH Meta AS (
    SELECT ResourceId,Engine,Environment,toBool(isNotNull(Environment)) AS EnvironmentKnown,JSONExtractRaw(SourceDescription,'partition') AS SourcePartition
    FROM $NChosenReads(ranges=(SELECT groupArray(RangeId) FROM $NNewestAnalyses(asof={asof:DateTime64(9, 'UTC')}) WHERE IsNewest),asof={asof:DateTime64(9, 'UTC')})
),
Findings AS (
    SELECT ResourceId,uniqExactIf(CaseId,Severity='high' AND Actionability IN ('needs-attention','optional-improvement')) AS HighFindings,uniqExactIf(CaseId,Actionability IN ('needs-attention','optional-improvement')) AS ActionableFindings
    FROM $NFindingWindow(from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})
    WHERE NOT Inactive GROUP BY ResourceId
),
Changes AS (
    SELECT ResourceId,count() AS RecentChanges
    FROM $NChangeWindow(from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})
    GROUP BY ResourceId
)
SELECT S.ResourceId AS ResourceId,M.Engine,S.Alias,S.DatabaseName,toBool(isNotNull(S.DatabaseName)) AS DatabaseNameKnown,M.Environment,M.EnvironmentKnown,M.SourcePartition,S.State,S.CollectedFrom,S.CollectedUntil,S.OriginalObservedFrom,S.OriginalObservedUntil,
    S.ActiveIncidents,S.UncertainIncidents,S.IncidentsWithoutNews,S.OldestNewsAt,ifNull(F.HighFindings,0) AS HighFindings,ifNull(F.ActionableFindings,0) AS ActionableFindings,ifNull(C.RecentChanges,0) AS RecentChanges,
    S.InputReadComplete,S.OutputRowsComplete,S.ContextIssues,S.LateSources,S.UnjudgedSources,S.ChangesJudgedAt
FROM $NStatusRows(asof={asof:DateTime64(9, 'UTC')},max_age_seconds={max_age_seconds:UInt32}) AS S
ALL LEFT JOIN Meta AS M ON S.ResourceId=M.ResourceId
ALL LEFT JOIN Findings AS F ON S.ResourceId=F.ResourceId
ALL LEFT JOIN Changes AS C ON S.ResourceId=C.ResourceId;
