CREATE OR REPLACE VIEW $NPublished SQL SECURITY INVOKER AS
SELECT * FROM CulpritPublishedNamespaceV1(contract=$CONTRACT,store=$STORE,captured_from=$FROM,asof={asof:DateTime64(9, 'UTC')});

CREATE OR REPLACE VIEW $NHeaders SQL SECURITY INVOKER AS
SELECT *,JSONExtractRaw(SourceDescription,'observation','data') AS Header,
    JSONExtractString(Header,'display','connection_alias') AS Alias,JSONExtractString(Header,'display','database_name') AS DatabaseName,
    JSONExtractString(Header,'display','environment') AS Environment
FROM $NPublished(asof={asof:DateTime64(9, 'UTC')}) WHERE JSONExtractString(SourceDescription,'observation','kind')='derived-diagnosis';

CREATE OR REPLACE VIEW $NMatches SQL SECURITY INVOKER AS
SELECT DISTINCT ResourceId FROM $NHeaders(asof={asof:DateTime64(9, 'UTC')})
WHERE Alias={resource:String} OR (JSONHas(Header,'display','database_name') AND JSONExtractRaw(Header,'display','database_name')!='null' AND DatabaseName={resource:String});

CREATE OR REPLACE VIEW $NIncidentRows SQL SECURITY INVOKER AS
SELECT * FROM CulpritIncidentsV1NamespaceRows(contract=$CONTRACT,store=$STORE,captured_from=$FROM,asof={asof:DateTime64(9, 'UTC')});

CREATE OR REPLACE VIEW $NFindingRows SQL SECURITY INVOKER AS
SELECT * FROM CulpritFindingsV1NamespaceRows(contract=$CONTRACT,store=$STORE,captured_from=$FROM,asof={asof:DateTime64(9, 'UTC')});

CREATE OR REPLACE VIEW $NChangeRows SQL SECURITY INVOKER AS
SELECT * FROM CulpritChangesV1NamespaceRows(contract=$CONTRACT,store=$STORE,captured_from=$FROM,asof={asof:DateTime64(9, 'UTC')});

CREATE OR REPLACE VIEW $NCompleteness SQL SECURITY INVOKER AS
WITH OutputRows AS (
    SELECT RangeId,'incidents' AS Family FROM $NIncidentRows(asof={asof:DateTime64(9, 'UTC')})
    UNION ALL SELECT RangeId,'findings' AS Family FROM $NFindingRows(asof={asof:DateTime64(9, 'UTC')})
    UNION ALL SELECT RangeId,'changes' AS Family FROM $NChangeRows(asof={asof:DateTime64(9, 'UTC')})
), Counts AS (
    SELECT RangeId,countIf(Family='incidents') AS IncidentRows,countIf(Family='findings') AS FindingRows,countIf(Family='changes') AS ChangeRows
    FROM OutputRows GROUP BY RangeId
)
SELECT H.*,ifNull(C.IncidentRows,0)=JSONExtractUInt(H.Header,'counts','incidents') AND ifNull(C.FindingRows,0)=JSONExtractUInt(H.Header,'counts','findings') AND ifNull(C.ChangeRows,0)=JSONExtractUInt(H.Header,'counts','changes') AS OutputRowsComplete
FROM $NHeaders(asof={asof:DateTime64(9, 'UTC')}) AS H
ALL LEFT JOIN Counts AS C ON H.RangeId=C.RangeId;

CREATE OR REPLACE VIEW $NIncidentCompleteness SQL SECURITY INVOKER AS
WITH Counts AS (SELECT RangeId,count() AS IncidentRows FROM $NIncidentRows(asof={asof:DateTime64(9, 'UTC')}) GROUP BY RangeId)
SELECT H.ResourceId AS ResourceId,ifNull(C.IncidentRows,0)=JSONExtractUInt(H.Header,'counts','incidents') AS IncidentRowsComplete
FROM $NHeaders(asof={asof:DateTime64(9, 'UTC')}) AS H
ALL LEFT JOIN Counts AS C ON H.RangeId=C.RangeId;

CREATE OR REPLACE VIEW $NResources SQL SECURITY INVOKER AS
SELECT SourceId,LogicalSourceId,Engine,Alias,DatabaseName,toBool(JSONHas(Header,'display','database_name') AND JSONExtractRaw(Header,'display','database_name')!='null') AS DatabaseNameKnown,Environment,toBool(JSONHas(Header,'display','environment') AND JSONExtractRaw(Header,'display','environment')!='null') AS EnvironmentKnown,CollectedFrom,CollectedUntil,
    JSONExtractRaw(SourceDescription,'partition') AS SourcePartition,JSONExtractString(Header,'observed_from') AS OriginalObservedFrom,JSONExtractString(Header,'observed_until') AS OriginalObservedUntil,
    JSONExtractString(Header,'rules_version') AS RulesVersion,JSONExtractRaw(Header,'analyzer') AS Analyzer,
    JSONExtractBool(Header,'input_read_complete') AS InputReadComplete,OutputRowsComplete,JSONExtractRaw(Header,'output_coverage') AS OutputCoverage,
    JSONExtractRaw(Header,'counts') AS Counts,JSONExtractRaw(Header,'context_issues') AS ContextIssues
FROM $NCompleteness(asof={asof:DateTime64(9, 'UTC')});

CREATE OR REPLACE VIEW $NAnalyses SQL SECURITY INVOKER AS
WITH Analyses AS (SELECT *,toBool(ifNull(($ANALYZER_MATCH) AND RulesVersion=$RULES,0)) AS ConfiguredRules FROM $NIncidentRows(asof={asof:DateTime64(9, 'UTC')})),
Ranked AS (SELECT *,rank() OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,Revision,RevisionId ORDER BY isNull(RecordedAt),$SHOWN_FIRST) AS AnalysisRank,
    first_value(AnalysisId) OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,Revision,RevisionId ORDER BY isNull(RecordedAt),$SHOWN_FIRST) AS ShownAnalysis FROM Analyses)
SELECT * EXCEPT (ShownAnalysis),
    uniqExactIf(AnalysisId,AnalysisId!=ShownAnalysis AND isNotNull(RecordedAt)) OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,Revision,RevisionId) AS OtherAnalyses,
    groupUniqArrayIf(RulesVersion,AnalysisId!=ShownAnalysis AND isNotNull(RecordedAt)) OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,Revision,RevisionId) AS OtherRulesVersions
FROM Ranked;

CREATE OR REPLACE VIEW $NConsistentOriginals SQL SECURITY INVOKER AS
WITH Originals AS (
    SELECT *,uniqExact((RevisionId,OriginalRecordedAt,Lifecycle,OriginalReference)) OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,Revision) AS OriginalVersions,
        max(Revision) OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion) AS HeadRevision,
        uniqExactIf((RevisionId,OriginalRecordedAt,Lifecycle,OriginalReference),Revision=toDecimal128(1,0)) OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion) AS FirstOriginalVersions,
        countIf(Revision=toDecimal128(1,0) AND RevisionId!='' AND isNotNull(OriginalRecordedAt) AND Lifecycle IN ('active','resolved','uncertain','no-longer-observed','not-followed') AND OriginalReference!='' AND OriginalReference!='null' AND OriginalReference!='{}') OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion) AS FirstValidRows,
        anyIf(OriginalRecordedAt,Revision=toDecimal128(1,0)) OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion) AS FirstOriginalClock
    FROM $NAnalyses(asof={asof:DateTime64(9, 'UTC')})
)
SELECT * EXCEPT (OriginalVersions,FirstOriginalVersions,FirstValidRows,FirstOriginalClock),
    if(FirstOriginalVersions=1 AND FirstValidRows>0,FirstOriginalClock,NULL) AS FirstRecordedObservation
FROM Originals WHERE OriginalVersions=1
AND RevisionId!='' AND isNotNull(OriginalRecordedAt) AND Lifecycle IN ('active','resolved','uncertain','no-longer-observed','not-followed') AND OriginalReference!='' AND OriginalReference!='null' AND OriginalReference!='{}';

CREATE OR REPLACE VIEW $NHeadBasis SQL SECURITY INVOKER AS
WITH CompleteResources AS (SELECT ResourceId FROM $NIncidentCompleteness(asof={asof:DateTime64(9, 'UTC')}) GROUP BY ResourceId HAVING countIf(NOT IncidentRowsComplete)=0),
Originals AS (SELECT * FROM $NConsistentOriginals(asof={asof:DateTime64(9, 'UTC')}))
SELECT * EXCEPT (HeadRevision,AnalysisRank) FROM Originals WHERE Revision=HeadRevision AND AnalysisRank=1 AND isNotNull(RecordedAt) AND ResourceId IN (SELECT ResourceId FROM CompleteResources);

CREATE OR REPLACE VIEW $NHeads SQL SECURITY INVOKER AS
WITH Bodies AS (SELECT *,uniqExact((AnalysisId,DetailSha256,InputReadComplete,OutputCoverage,OutputLimitations,FindingEvaluations,ChangeEvaluations,ContextIssues,OriginalObservedFrom,OriginalObservedUntil,InputReferences,AnalysisOrigin,Language)) OVER (PARTITION BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion) AS BodyVersions
    FROM $NHeadBasis(asof={asof:DateTime64(9, 'UTC')}))
SELECT * EXCEPT (BodyVersions) FROM Bodies WHERE BodyVersions=1
ORDER BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,RangeId,BatchId,RowOrdinal LIMIT 1 BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion;

CREATE OR REPLACE VIEW $NIncidentWindow SQL SECURITY INVOKER AS
SELECT ResourceId,ConnectionAlias,DatabaseName,toBool(isNotNull(DatabaseName)) AS DatabaseNameKnown,Environment,toBool(isNotNull(Environment)) AS EnvironmentKnown,Title,Lifecycle,EnrichmentStatus,VictimSummary,AttributionStatus,Participants,WaitEdges,SharedWaits,ResponsibleParts,Headline,toBool(isNotNull(Headline)) AS HeadlineKnown,Sql,toBool(isNotNull(Sql)) AS SqlKnown,SqlKind,toBool(isNotNull(SqlKind)) AS SqlKindKnown,QueryIds,PlanIds,Claims,Score,Waiting,Confidence,ConfidenceReasons,DeveloperAction,Verification,OriginalRecordedAt,OriginalObservedFrom,OriginalObservedUntil,OriginalIntervalFrom,OriginalIntervalUntil,OriginalScope,OriginalScopeId,OriginalSource,TargetId,EpisodeId,ControllerVersion,Revision,RevisionId,Details,RecordedAt AS InterpretationRecordedAt,RulesVersion,Analyzer,InputReadComplete,OutputCoverage,OutputLimitations,ContextIssues,ConfiguredRules,OtherAnalyses,OtherRulesVersions FROM $NHeads(asof={asof:DateTime64(9, 'UTC')})
WHERE {from:DateTime64(9, 'UTC')}>=$FROM AND {from:DateTime64(9, 'UTC')}<{until:DateTime64(9, 'UTC')} AND {until:DateTime64(9, 'UTC')}<={asof:DateTime64(9, 'UTC')}
AND ((OriginalObservedFrom<{until:DateTime64(9, 'UTC')} AND OriginalObservedUntil>={from:DateTime64(9, 'UTC')})
 OR (OriginalIntervalFrom<{until:DateTime64(9, 'UTC')} AND OriginalIntervalUntil>={from:DateTime64(9, 'UTC')})
 OR (OriginalRecordedAt>={from:DateTime64(9, 'UTC')} AND OriginalRecordedAt<{until:DateTime64(9, 'UTC')}));

CREATE OR REPLACE VIEW $NIncidents SQL SECURITY INVOKER AS
WITH (SELECT groupArray(ResourceId) FROM $NMatches(resource={resource:String},asof={asof:DateTime64(9, 'UTC')})) AS Matches
SELECT * EXCEPT (ResourceId) FROM $NIncidentWindow(from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})
WHERE has(Matches,ResourceId) AND length(Matches)=1;


CREATE OR REPLACE VIEW $NHistoryWindow SQL SECURITY INVOKER AS
SELECT ResourceId,ConnectionAlias,DatabaseName,toBool(isNotNull(DatabaseName)) AS DatabaseNameKnown,Environment,toBool(isNotNull(Environment)) AS EnvironmentKnown,Title,Lifecycle,EnrichmentStatus,VictimSummary,AttributionStatus,Participants,WaitEdges,SharedWaits,ResponsibleParts,Headline,toBool(isNotNull(Headline)) AS HeadlineKnown,Sql,toBool(isNotNull(Sql)) AS SqlKnown,SqlKind,toBool(isNotNull(SqlKind)) AS SqlKindKnown,QueryIds,PlanIds,Claims,Score,Waiting,Confidence,ConfidenceReasons,DeveloperAction,Verification,OriginalRecordedAt,OriginalObservedFrom,OriginalObservedUntil,OriginalIntervalFrom,OriginalIntervalUntil,OriginalScope,OriginalScopeId,OriginalSource,TargetId,EpisodeId,ControllerVersion,Revision,RevisionId,Details,RecordedAt AS InterpretationRecordedAt,RulesVersion,Analyzer,InputReadComplete,OutputCoverage,OutputLimitations,ContextIssues,ConfiguredRules,OtherAnalyses,OtherRulesVersions FROM $NAnalyses(asof={asof:DateTime64(9, 'UTC')})
WHERE {from:DateTime64(9, 'UTC')}>=$FROM AND {from:DateTime64(9, 'UTC')}<{until:DateTime64(9, 'UTC')} AND {until:DateTime64(9, 'UTC')}<={asof:DateTime64(9, 'UTC')} AND AnalysisRank=1 AND isNotNull(RecordedAt)
AND OriginalRecordedAt>={from:DateTime64(9, 'UTC')} AND OriginalRecordedAt<{until:DateTime64(9, 'UTC')};

CREATE OR REPLACE VIEW $NIncidentHistory SQL SECURITY INVOKER AS
WITH (SELECT groupArray(ResourceId) FROM $NMatches(resource={resource:String},asof={asof:DateTime64(9, 'UTC')})) AS Matches
SELECT * EXCEPT (ResourceId) FROM $NHistoryWindow(from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})
WHERE has(Matches,ResourceId) AND length(Matches)=1;

CREATE OR REPLACE VIEW $NFindingWindow SQL SECURITY INVOKER AS
SELECT ResourceId,ConnectionAlias,DatabaseName,toBool(isNotNull(DatabaseName)) AS DatabaseNameKnown,Environment,toBool(isNotNull(Environment)) AS EnvironmentKnown,Title,Summary,CaseId,SubjectId,FindingId,CheckId,Severity,Actionability,Confidence,Subject,Impact,Metrics,Headline,toBool(isNotNull(Headline)) AS HeadlineKnown,Sql,toBool(isNotNull(Sql)) AS SqlKnown,SqlKind,toBool(isNotNull(SqlKind)) AS SqlKindKnown,QueryIds,PlanIds,AffectedQueries,Participants,ResponsibleParts,AttributionStatus,Claims,Score,Shares,SharesOverDay,ConfidenceReasons,Outlook,DeveloperAction,Verification,Caveats,Inactive,Guidance,OriginalObservedFrom,OriginalObservedUntil,SourceId,LogicalSourceId,Details,RecordedAt AS InterpretationRecordedAt,RulesVersion,Analyzer,FindingEvaluations,InputReadComplete,OutputCoverage,OutputLimitations,ContextIssues FROM $NFindingRows(asof={asof:DateTime64(9, 'UTC')})
WHERE {from:DateTime64(9, 'UTC')}>=$FROM AND {from:DateTime64(9, 'UTC')}<{until:DateTime64(9, 'UTC')} AND {until:DateTime64(9, 'UTC')}<={asof:DateTime64(9, 'UTC')} AND ($ANALYZER_MATCH) AND RulesVersion=$RULES
AND OriginalObservedFrom<{until:DateTime64(9, 'UTC')} AND (OriginalObservedUntil>{from:DateTime64(9, 'UTC')} OR OriginalObservedFrom>={from:DateTime64(9, 'UTC')});

CREATE OR REPLACE VIEW $NFindingHistory SQL SECURITY INVOKER AS
WITH (SELECT groupArray(ResourceId) FROM $NMatches(resource={resource:String},asof={asof:DateTime64(9, 'UTC')})) AS Matches
SELECT * EXCEPT (ResourceId) FROM $NFindingWindow(from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})
WHERE has(Matches,ResourceId) AND length(Matches)=1;

CREATE OR REPLACE VIEW $NFindings SQL SECURITY INVOKER AS
SELECT * FROM $NFindingHistory(resource={resource:String},from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})
ORDER BY OriginalObservedUntil DESC,InterpretationRecordedAt DESC,FindingId LIMIT 1 BY CaseId;

CREATE OR REPLACE VIEW $NWarnings SQL SECURITY INVOKER AS
WITH (SELECT groupArray(ResourceId) FROM $NMatches(resource={resource:String},asof={asof:DateTime64(9, 'UTC')})) AS Matches,
Found AS (
    SELECT * FROM $NFindingHistory(resource={resource:String},from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})
    WHERE JSONExtractString(ifNull(Outlook,''),'kind')!='' AND NOT Inactive
),
Judged AS (
    SELECT JSONExtractString(State,'check') AS JudgedCheck,max(parseDateTime64BestEffortOrNull(JSONExtractString(Header,'observed_until'),9,'UTC')) AS LastJudgedAt FROM $NHeaders(asof={asof:DateTime64(9, 'UTC')})
    ARRAY JOIN JSONExtractArrayRaw(Header,'finding_evaluations','checks') AS State
    WHERE has(Matches,ResourceId) AND length(Matches)=1 AND ($HEADER_ANALYZER_MATCH) AND JSONExtractString(Header,'rules_version')=$RULES
    AND parseDateTime64BestEffortOrNull(JSONExtractString(Header,'observed_until'),9,'UTC')>={from:DateTime64(9, 'UTC')} AND parseDateTime64BestEffortOrNull(JSONExtractString(Header,'observed_until'),9,'UTC')<={until:DateTime64(9, 'UTC')}
    AND JSONExtractString(State,'check') IN (SELECT CheckId FROM Found) AND JSONExtractUInt(State,'unlisted')=0
    AND if(JSONExtractString(State,'reason')='',JSONExtractString(State,'status') IN ($CONCLUSIVE),JSONExtractString(State,'status') IN ($CONCLUSIVE_IF_LIMITED))
    GROUP BY JudgedCheck
)
SELECT * EXCEPT (JudgedCheck,LastJudgedAt),min(OriginalObservedUntil) OVER (PARTITION BY CaseId) AS FoundSince,
    uniqExact(toDate(OriginalObservedFrom,'UTC')) OVER (PARTITION BY CaseId) AS FoundOnDays,toBool(ifNull(OriginalObservedUntil>=LastJudgedAt,1)) AS StillFound
FROM Found ANY LEFT JOIN Judged ON CheckId=JudgedCheck
ORDER BY OriginalObservedUntil DESC,InterpretationRecordedAt DESC,FindingId LIMIT 1 BY CaseId;

CREATE OR REPLACE VIEW $NWarningsDuring SQL SECURITY INVOKER AS
SELECT *,toBool(0) AS PublicationTimeKnown FROM $NWarnings(resource={resource:String},from={window_from:DateTime64(9, 'UTC')},until={window_until:DateTime64(9, 'UTC')},asof=now64(9,'UTC'));

CREATE OR REPLACE VIEW $NChangeWindow SQL SECURITY INVOKER AS
SELECT ResourceId,ConnectionAlias,DatabaseName,toBool(isNotNull(DatabaseName)) AS DatabaseNameKnown,Environment,toBool(isNotNull(Environment)) AS EnvironmentKnown,Title,Detail,toBool(isNotNull(Detail)) AS DetailKnown,ChangeId,ChangeKind,OriginalSource,Action,toBool(isNotNull(Action)) AS ActionKnown,ChangedAt,ChangedAfter,toBool(isNotNull(ChangedAfter)) AS ChangedAfterKnown,ChangedUntil,toBool(isNotNull(ChangedUntil)) AS ChangedUntilKnown,TableName,toBool(isNotNull(TableName)) AS TableNameKnown,ObjectName,toBool(isNotNull(ObjectName)) AS ObjectNameKnown,OriginalObservedFrom,OriginalObservedUntil,SourceId,LogicalSourceId,Details,RecordedAt AS InterpretationRecordedAt,RulesVersion,Analyzer,ChangeEvaluations,InputReadComplete,OutputCoverage,OutputLimitations,ContextIssues FROM $NChangeRows(asof={asof:DateTime64(9, 'UTC')})
WHERE {from:DateTime64(9, 'UTC')}>=$FROM AND {from:DateTime64(9, 'UTC')}<{until:DateTime64(9, 'UTC')} AND {until:DateTime64(9, 'UTC')}<={asof:DateTime64(9, 'UTC')} AND ($ANALYZER_MATCH) AND RulesVersion=$RULES
AND OriginalObservedFrom<{until:DateTime64(9, 'UTC')} AND (OriginalObservedUntil>{from:DateTime64(9, 'UTC')} OR OriginalObservedFrom>={from:DateTime64(9, 'UTC')});

CREATE OR REPLACE VIEW $NChanges SQL SECURITY INVOKER AS
WITH (SELECT groupArray(ResourceId) FROM $NMatches(resource={resource:String},asof={asof:DateTime64(9, 'UTC')})) AS Matches
SELECT * EXCEPT (ResourceId) FROM $NChangeWindow(from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})
WHERE has(Matches,ResourceId) AND length(Matches)=1;


CREATE OR REPLACE VIEW $NNewIncidentWindow SQL SECURITY INVOKER AS
WITH CompleteResources AS (SELECT ResourceId FROM $NCompleteness(asof={asof:DateTime64(9, 'UTC')}) GROUP BY ResourceId HAVING countIf(NOT OutputRowsComplete)=0),
Heads AS (SELECT * FROM $NHeads(asof={asof:DateTime64(9, 'UTC')}) WHERE ResourceId IN (SELECT ResourceId FROM CompleteResources)
    AND {from:DateTime64(9, 'UTC')}>=$FROM AND {from:DateTime64(9, 'UTC')}<{until:DateTime64(9, 'UTC')} AND {until:DateTime64(9, 'UTC')}<={asof:DateTime64(9, 'UTC')}
    AND Lifecycle='active' AND InputReadComplete AND JSONExtractString(OutputCoverage,'incidents','state')='evaluated'
    AND FirstRecordedObservation>={from:DateTime64(9, 'UTC')} AND FirstRecordedObservation<{until:DateTime64(9, 'UTC')})
SELECT H.ResourceId,H.EpisodeId,H.ControllerVersion,H.OriginalScopeId,H.OriginalSource,H.TargetId,H.FirstRecordedObservation,parseDateTime64BestEffort(H.NativeFirstSeenAt,9,'UTC') AS SeenFrom,
    H.ConnectionAlias,H.DatabaseName,H.Title,H.Lifecycle,H.EnrichmentStatus,H.VictimSummary,H.AttributionStatus,H.Participants,H.WaitEdges,H.SharedWaits,H.ResponsibleParts,H.Headline,toBool(isNotNull(H.Headline)) AS HeadlineKnown,H.Sql,toBool(isNotNull(H.Sql)) AS SqlKnown,H.SqlKind,toBool(isNotNull(H.SqlKind)) AS SqlKindKnown,H.QueryIds,H.PlanIds,H.Claims,H.Score,H.Waiting,H.Confidence,H.ConfidenceReasons,H.DeveloperAction,H.Verification,
    H.OriginalRecordedAt,H.OriginalObservedFrom,H.OriginalObservedUntil,H.OriginalIntervalFrom,H.OriginalIntervalUntil,H.Revision,H.RevisionId,H.RecordedAt AS InterpretationRecordedAt,H.OutputLimitations,H.ContextIssues,H.ConfiguredRules,H.OtherAnalyses,H.OtherRulesVersions
FROM Heads AS H;

CREATE OR REPLACE VIEW $NNewIncidents SQL SECURITY INVOKER AS
WITH (SELECT groupArray(ResourceId) FROM $NMatches(resource={resource:String},asof={asof:DateTime64(9, 'UTC')})) AS Matches
SELECT * EXCEPT (ResourceId) FROM $NNewIncidentWindow(from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})
WHERE has(Matches,ResourceId) AND length(Matches)=1;


CREATE OR REPLACE VIEW $NStatusRows SQL SECURITY INVOKER AS
WITH Headers AS (SELECT *,max(CollectedUntil) OVER (PARTITION BY ResourceId,SourceId,LogicalSourceId) AS LastAcquired
    FROM $NCompleteness(asof={asof:DateTime64(9, 'UTC')})),
OriginalHeads AS (SELECT ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion FROM $NIncidentRows(asof={asof:DateTime64(9, 'UTC')}) GROUP BY ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion),
OriginalCounts AS (SELECT ResourceId,count() AS OriginalHeadCount FROM OriginalHeads GROUP BY ResourceId),
SelectedCounts AS (SELECT ResourceId,count() AS SelectedHeadCount,countIf(isNull(FirstRecordedObservation)) AS UnavailableFirst FROM $NHeads(asof={asof:DateTime64(9, 'UTC')}) GROUP BY ResourceId)
SELECT ResourceId,LogicalSourceId,multiIf({max_age_seconds:UInt32}=0,'invalid-max-age',isNull(parseDateTime64BestEffortOrNull(JSONExtractString(Header,'observed_until'),9,'UTC')),'unknown-clock',parseDateTime64BestEffortOrNull(JSONExtractString(Header,'observed_until'),9,'UTC')>{asof:DateTime64(9, 'UTC')},'clock-boundary',parseDateTime64BestEffortOrNull(JSONExtractString(Header,'observed_until'),9,'UTC')<{asof:DateTime64(9, 'UTC')}-toIntervalSecond({max_age_seconds:UInt32}),'stale',
    NOT ($HEADER_ANALYZER_MATCH) OR JSONExtractString(Header,'rules_version')!=$RULES,'rules-unavailable',NOT OutputRowsComplete,'incomplete-output',NOT JSONExtractBool(Header,'input_read_complete') OR length(JSONExtractArrayRaw(Header,'context_issues'))>0 OR JSONExtractString(Header,'output_coverage','incidents','state')!='evaluated' OR JSONExtractString(Header,'output_coverage','findings','state')!='evaluated' OR JSONExtractString(Header,'output_coverage','changes','state')!='evaluated','partial',ifNull(O.OriginalHeadCount,0)-ifNull(S.SelectedHeadCount,0)>0,'head-interpretation-unavailable',ifNull(S.UnavailableFirst,0)>0,'first-observation-unavailable','observed') AS State,
    Alias,DatabaseName,SourceId,CollectedFrom,CollectedUntil,JSONExtractString(Header,'observed_from') AS OriginalObservedFrom,JSONExtractString(Header,'observed_until') AS OriginalObservedUntil,
    JSONExtractBool(Header,'input_read_complete') AS InputReadComplete,OutputRowsComplete,JSONExtractRaw(Header,'output_coverage') AS OutputCoverage,
    JSONExtractRaw(Header,'counts') AS Counts,JSONExtractRaw(Header,'context_issues') AS ContextIssues,ifNull(O.OriginalHeadCount,0)-ifNull(S.SelectedHeadCount,0) AS UnselectedIncidentHeads,ifNull(S.UnavailableFirst,0) AS UnavailableFirstObservations,'unknown' AS NativeHistoryCoverage,parseDateTime64BestEffortOrNull(JSONExtractString(Header,'recorded_at'),9,'UTC') AS InterpretationRecordedAt
FROM Headers ALL LEFT JOIN OriginalCounts AS O USING (ResourceId) ALL LEFT JOIN SelectedCounts AS S USING (ResourceId) WHERE CollectedUntil=LastAcquired;

CREATE OR REPLACE VIEW $NStatus SQL SECURITY INVOKER AS
WITH (SELECT groupArray(ResourceId) FROM $NMatches(resource={resource:String},asof={asof:DateTime64(9, 'UTC')})) AS Matches,
StatusRows AS (
    SELECT false AS IsPlaceholder,* EXCEPT (ResourceId,LogicalSourceId) FROM $NStatusRows(asof={asof:DateTime64(9, 'UTC')},max_age_seconds={max_age_seconds:UInt32}) WHERE has(Matches,ResourceId) AND length(Matches)=1
    UNION ALL SELECT true AS IsPlaceholder,multiIf(length(Matches)=0,'unknown-label',length(Matches)!=1,'ambiguous-label','no-published-analysis') AS State,
    {resource:String} AS Alias,'' AS DatabaseName,'' AS SourceId,NULL AS CollectedFrom,NULL AS CollectedUntil,'' AS OriginalObservedFrom,'' AS OriginalObservedUntil,
    false AS InputReadComplete,false AS OutputRowsComplete,'null' AS OutputCoverage,'null' AS Counts,'[]' AS ContextIssues,0 AS UnselectedIncidentHeads,0 AS UnavailableFirstObservations,'unknown' AS NativeHistoryCoverage,NULL AS InterpretationRecordedAt
), Counted AS (SELECT *,count() OVER () AS AllRows FROM StatusRows)
SELECT * EXCEPT (IsPlaceholder,AllRows) FROM Counted WHERE NOT IsPlaceholder OR AllRows=1;


CREATE OR REPLACE VIEW $NIncidentsDuring SQL SECURITY INVOKER AS
SELECT *,toBool(0) AS PublicationTimeKnown FROM $NIncidents(resource={resource:String},from={window_from:DateTime64(9, 'UTC')},until={window_until:DateTime64(9, 'UTC')},asof=now64(9,'UTC'));

CREATE OR REPLACE VIEW $NFindingsDuring SQL SECURITY INVOKER AS
SELECT *,toBool(0) AS PublicationTimeKnown FROM $NFindings(resource={resource:String},from={window_from:DateTime64(9, 'UTC')},until={window_until:DateTime64(9, 'UTC')},asof=now64(9,'UTC'));

CREATE OR REPLACE VIEW $NChangesDuring SQL SECURITY INVOKER AS
SELECT *,toBool(0) AS PublicationTimeKnown FROM $NChanges(resource={resource:String},from={window_from:DateTime64(9, 'UTC')},until={window_until:DateTime64(9, 'UTC')},asof=now64(9,'UTC'));

CREATE OR REPLACE VIEW $NRecordedIncidentAlertsDuring SQL SECURITY INVOKER AS
SELECT *,toBool(0) AS PublicationTimeKnown FROM $NNewIncidents(resource={resource:String},from={window_from:DateTime64(9, 'UTC')},until={window_until:DateTime64(9, 'UTC')},asof=now64(9,'UTC'));

CREATE OR REPLACE VIEW $NNewHighFindings SQL SECURITY INVOKER AS
SELECT * FROM $NFindingHistory(resource={resource:String},from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})
WHERE Severity='high' AND Actionability IN ('needs-attention','optional-improvement') AND NOT Inactive AND InputReadComplete AND JSONExtractString(OutputCoverage,'findings','state')='evaluated'
ORDER BY OriginalObservedUntil DESC,InterpretationRecordedAt DESC,FindingId LIMIT 1 BY CaseId;

CREATE OR REPLACE VIEW $NNewHighFindingsDuring SQL SECURITY INVOKER AS
SELECT *,toBool(0) AS PublicationTimeKnown FROM $NNewHighFindings(resource={resource:String},from={window_from:DateTime64(9, 'UTC')},until={window_until:DateTime64(9, 'UTC')},asof=now64(9,'UTC'));

CREATE OR REPLACE VIEW $NNewRegressions SQL SECURITY INVOKER AS
WITH Marks AS (
    SELECT ConnectionAlias,groupUniqArray(8)(concat(ChangeKind,': ',Title)) AS ProximityMarks
    FROM $NChanges(resource={resource:String},from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')})
    WHERE ChangeKind IN ('mark','index','setting','code','version')
    GROUP BY ConnectionAlias
)
SELECT F.*,ifNull(M.ProximityMarks,emptyArrayString()) AS ProximityMarks,toBool(0) AS ProximityProof
FROM $NFindingHistory(resource={resource:String},from={from:DateTime64(9, 'UTC')},until={until:DateTime64(9, 'UTC')},asof={asof:DateTime64(9, 'UTC')}) AS F
ALL LEFT JOIN Marks AS M ON F.ConnectionAlias=M.ConnectionAlias
WHERE F.CheckId IN ($REGRESSION_CHECKS) AND F.Actionability IN ('needs-attention','optional-improvement') AND NOT F.Inactive AND F.InputReadComplete AND JSONExtractString(F.OutputCoverage,'findings','state')='evaluated'
ORDER BY F.OriginalObservedUntil DESC,F.InterpretationRecordedAt DESC,F.FindingId LIMIT 1 BY F.CaseId;

CREATE OR REPLACE VIEW $NNewRegressionsDuring SQL SECURITY INVOKER AS
SELECT *,toBool(0) AS PublicationTimeKnown FROM $NNewRegressions(resource={resource:String},from={window_from:DateTime64(9, 'UTC')},until={window_until:DateTime64(9, 'UTC')},asof=now64(9,'UTC'));

CREATE OR REPLACE VIEW $NStatusNow SQL SECURITY INVOKER AS
SELECT *,toBool(0) AS PublicationTimeKnown FROM $NStatus(resource={resource:String},asof=now64(9,'UTC'),max_age_seconds={max_age_seconds:UInt32});

CREATE OR REPLACE VIEW $NDeadlockWindow SQL SECURITY INVOKER AS
SELECT ResourceId,ResourceKind,SourceId,LogicalSourceId,EventPosition,EventAt,Pattern,ProcessCount,ResourceCount,VictimCount,DetailState,Details,CollectedFrom,CollectedUntil
FROM CulpritDeadlocksV1NamespaceRows(contract=$CONTRACT,store=$STORE,captured_from=$FROM,asof={asof:DateTime64(9, 'UTC')})
WHERE {from:DateTime64(9, 'UTC')}>=$FROM AND {from:DateTime64(9, 'UTC')}<{until:DateTime64(9, 'UTC')} AND {until:DateTime64(9, 'UTC')}<={asof:DateTime64(9, 'UTC')} AND EventAt>={from:DateTime64(9, 'UTC')} AND EventAt<{until:DateTime64(9, 'UTC')};

CREATE OR REPLACE VIEW $NDeadlocksDuring SQL SECURITY INVOKER AS
WITH (SELECT groupArray(ResourceId) FROM $NMatches(resource={resource:String},asof=now64(9,'UTC'))) AS Matches
SELECT * FROM $NDeadlockWindow(from={window_from:DateTime64(9, 'UTC')},until={window_until:DateTime64(9, 'UTC')},asof=now64(9,'UTC')) WHERE has(Matches,ResourceId) AND length(Matches)=1;

CREATE OR REPLACE VIEW $NCollectionStatus SQL SECURITY INVOKER AS
WITH Rows AS (SELECT *,max(CollectedUntil) OVER (PARTITION BY ResourceId,SourceId,LogicalSourceId) AS LastAcquired
    FROM $NPublished(asof={asof:DateTime64(9, 'UTC')}) WHERE JSONExtractString(SourceDescription,'observation','kind') NOT IN ('derived-diagnosis','diagnostic-context')),
Names AS (SELECT ResourceId,groupUniqArray(16)(Alias) AS RetainedAliases FROM $NHeaders(asof={asof:DateTime64(9, 'UTC')}) GROUP BY ResourceId)
SELECT ResourceId,ResourceKind,SourceId,LogicalSourceId,SourceName,Engine,RetainedAliases,CollectedFrom,CollectedUntil,
    IntervalFrom AS NativeIntervalFrom,IntervalUntil AS NativeIntervalUntil,ObservedFrom AS NativeObservedFrom,ObservedUntil AS NativeObservedUntil,SourceContinuity,ReferenceCoverage,
    JSONExtractRaw(SourceDescription,'observation') AS SourceCoverage,
    multiIf({max_age_seconds:UInt32}=0,'invalid-max-age',isNull(CollectedUntil),'unknown-clock',CollectedUntil>{asof:DateTime64(9, 'UTC')},'clock-boundary',CollectedUntil<{asof:DateTime64(9, 'UTC')}-toIntervalSecond({max_age_seconds:UInt32}),'stale','observed-acquisition') AS State,
    false AS ConfiguredFleetKnown,false AS PublicationTimeKnown
FROM Rows ALL LEFT JOIN Names USING (ResourceId) WHERE CollectedUntil=LastAcquired;

CREATE OR REPLACE VIEW $NFleetSummary SQL SECURITY INVOKER AS
WITH Status AS (
    SELECT * FROM $NStatusRows(asof={asof:DateTime64(9, 'UTC')},max_age_seconds={max_age_seconds:UInt32})
    ORDER BY ResourceId ASC,CollectedUntil DESC,SourceId DESC,LogicalSourceId DESC
    LIMIT 1 BY ResourceId
),
Meta AS (
    SELECT ResourceId,Engine,Environment,toBool(JSONHas(Header,'display','environment') AND JSONExtractRaw(Header,'display','environment')!='null') AS EnvironmentKnown,JSONExtractRaw(SourceDescription,'partition') AS SourcePartition
    FROM $NHeaders(asof={asof:DateTime64(9, 'UTC')})
    ORDER BY ResourceId ASC,CollectedUntil DESC,SourceId DESC,RangeId DESC
    LIMIT 1 BY ResourceId
),
Incidents AS (
    SELECT ResourceId,countIf(Lifecycle='active') AS ActiveIncidents,countIf(Lifecycle='uncertain') AS UncertainIncidents
    FROM $NHeads(asof={asof:DateTime64(9, 'UTC')}) GROUP BY ResourceId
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
SELECT S.ResourceId,M.Engine,S.Alias,S.DatabaseName,toBool(S.DatabaseName!='') AS DatabaseNameKnown,M.Environment,M.EnvironmentKnown,M.SourcePartition,S.State,S.CollectedFrom,S.CollectedUntil,S.OriginalObservedFrom,S.OriginalObservedUntil,
    ifNull(I.ActiveIncidents,0) AS ActiveIncidents,ifNull(I.UncertainIncidents,0) AS UncertainIncidents,ifNull(F.HighFindings,0) AS HighFindings,ifNull(F.ActionableFindings,0) AS ActionableFindings,ifNull(C.RecentChanges,0) AS RecentChanges,
    S.InputReadComplete,S.OutputRowsComplete,S.ContextIssues
FROM Status AS S
ALL LEFT JOIN Meta AS M ON S.ResourceId=M.ResourceId
ALL LEFT JOIN Incidents AS I ON S.ResourceId=I.ResourceId
ALL LEFT JOIN Findings AS F ON S.ResourceId=F.ResourceId
ALL LEFT JOIN Changes AS C ON S.ResourceId=C.ResourceId;
