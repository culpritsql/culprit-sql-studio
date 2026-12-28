#!/usr/bin/env python3
"""Check or regenerate the app bindings from isolated Rust writers."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
ROSTER = frozenset({"Engine.ts", "DatabaseProduct.ts", "engines.json",
                    "Plan.ts", "AnyNativePlan.ts", "PlanRule.ts", "PlanFormat.ts"})
PLAN_MODEL = frozenset(name + ".ts" for name in """
    Severity Unit Metric Period UtcInstant Sha256Digest SqlIdent PlanRelationKind PlanRelationName
    PlanNodeNames PlanTemporaryTableUse PlanJoinKind PlanBitmapOperation PortablePlan
    ActualSummary ActivityClient ClientName Deadlock DeadlockFix DeadlockFixKind DeadlockFixMessages DeadlockGroup DeadlockMessages DeadlockPattern DeadlockProcess
    DeadlockReport DeadlockResource DefinitionPayload ExecutionProtection ExportFile ExportFormat ExportNote ExportOptions
    Guess ImportedEventDeadlock ImportedEventLocation InsightArea LockHolder Message MessageValue NativeLogIssue NativeLogLimits NativeLogProblem NodeKind NodeRuntime
    PayloadUnavailable PlanAccessRows PlanAutomaticIndex PlanChangedColumn PlanConversion PlanConversionIssue
    PlanCurrentTypeSchemaView PlanExecutionMode PlanFacts PlanIndexColumns PlanIndexHint PlanIndexSpool
    PlanInsight PlanInsightShare PlanInsights PlanKind PlanMeasurementRef PlanMemoryGrantFeedback
    PlanMemoryGrantFeedbackIssue PlanMemoryGrantFeedbackState PlanNode PlanNodeFacts PlanOperatorView
    PlanPageServerIoView PlanParameter PlanParameterComparison PlanParameterContext PlanParameterIssue
    PlanParameterUse PlanParameterUseKind PlanParameterValueState PlanParentRelationship PlanSample PlanSampleSource
    PlanScanCompletion PlanScanThread PlanStatementHints PlanView PlanWarning RelationalInput RelationalInputKind
    RelationalInputProvenance TriggerTiming WorkerSkew
""".split())
PLANS = frozenset(name + ".ts" for name in """
    ChangeKind NodeMatch PlanChange PlanDiff PlanDiffOutcome PlanDiffVerdict PlanRegion Scenario ScenarioKind
""".split())
NATIVE_PLAN = {
    "mssql": frozenset(name + ".ts" for name in """
        Handle MssqlPageWriteAccess PageWriteOperation
        PageServerReadAvailability PageServerReadExplanation
        PageServerReadStatistics PageServerReadSummary
        PageServerReadReport PageServerReadEntry PageServerReadEntryIdentity
        FocusSourceState RequestMemoryMembership CompilationAdmissionMembership
        QueryRuntimeFragmentEntry QueryRuntimeFragmentReport QueryWaitFragmentEntry
        QueryWaitFragmentReport QueryRuntimeFragmentMetric
        ActivityRequestSelector AskedRequests MssqlPageTaskIdentity PageTaskHolderBound PageTaskHolderExplanation
        PageTaskHolderRelation PageTaskHolderReport PageWaitRelation PageWaitRequestState PageWriterTargetState
        PageWaitWriterReport PageWaitWriterExplanation PageWriterRelation
        QueryStoreScope TuningExplanation TuningReport
        MappedPageTarget PageHeaderFacts PageTargetIdentityBasis PageTargetScope PageTaskHolderTargetCheck
        PageWaitActivityReference PageWaitBlockingBasis PageWaitBlockingContext PageWaitBlockingIssue
        PageWaitBlockingParticipation PageWaitExplanation PageWaitObject PageWaitRecordedIncident
        PageWaitRecordedRequest PageWaitReport PageWaitTargetKind PageWaitTaskReference
        OutputGrantRetentionStatus OutputGrantRetentionReport
        BackupHistoryEntry BackupHistoryReport MssqlAzureSqlBackup MssqlBackupFlags MssqlBackupHistoryProfile
        MssqlBackupHistoryScope MssqlBackupLsns MssqlBackupRecord MssqlBackupSoftware MssqlBackupType
        MssqlMsdbBackup
        TaskAllocationActivity TaskSpaceCurrentRequest TaskSpaceExplanation TaskSpaceIdentity TaskSpaceReport
        MssqlTableMemoryMetadata TableMemoryOrigin TableMemoryReport
        CachedStatementIdentity CompletedSpillEntry CompletedSpillReference CompletedSpillReport
        CompletedSpillState CompletedSpillStatementBinding StatementGrantExplanation StatementGrantRead
        StatementGrantReport
        FullTextPopulationEntry FullTextPopulationOrigin FullTextPopulationReport MssqlFullTextPopulationMetadata
        MssqlFullTextPopulationTarget
        ColumnstoreRowgroupEntry ColumnstoreRowgroupReport MssqlColumnstoreTarget
        ManagedInstanceResourceField ManagedInstanceResourceInterval ManagedInstanceResourceReport
        MssqlManagedInstanceResourceLayout
        LabelledSection MssqlDataset MssqlFocusedRecipeKind MssqlQuestion
        StorageEntry StorageReport
        CounterRatioEntry CounterRatioReport MssqlResourceGovernorCounterKind PerformanceCounterPopulation
        PerformanceCounterFamily MssqlResourceGovernorCounterContext
        PerformanceCounterAvailability PerformanceCounterEntry PerformanceCounterReport
        InstanceResourceField InstanceResourceGroup InstanceResourceReport MssqlNumaNodeKind NumaNodeEntry
        NumaNodeField NumaNodeFieldAvailability NumaNodePopulationReport NumaNodeReport ProcessCpuIntervalReport
        ProcessCpuPopulationReport ProcessCpuReport SchedulerEntry SchedulerField SchedulerFieldAvailability
        SchedulerReport SchedulerUnqualifiedValue
        CompilationChange CompilationComparisonIssue CompilationComparisonReport CompilationExplanation
        CompilationReport QueryStoreDefinitionNamespace QueryStoreDefinitionRead QueryStoreStatementBinding
        QueryStoreStatementExplanation
        CdcReport ChangeFeedReport
        CacheEntryContextDifference CacheEntryMemoryExplanation CacheEntryMemoryReport
        CacheEntryPopulationComparison CacheEntryRetainedChange
        CompilerAdmissionReport CompilerGatewayExplanation CompilerWaiterExplanation GrantStatementRelationship
        DatabasePropertiesReport DatabasePropertyField IndexConfigurationEntry IndexConfigurationField
        IndexConfigurationReport
        IndexedViewIndexEntry IndexedViewsReport MssqlCatalogAvailability MssqlIndexParentKind MssqlIndexUsage
        MssqlIndexUsageCounters PartitionConfigurationEntry TableFullTextEntry TableFullTextReport
        TableTemporalEntry TableTemporalField TableTemporalReport
        ExtendedEventsBatch ExtendedEventsFormat
        MssqlCatalogIndexColumn MssqlCurrentTableType MssqlCurrentTypeColumn MssqlCurrentTypeIndex
        MssqlCurrentTypeModule MssqlCurrentTypeParameter MssqlCurrentTypeSchema MssqlCurrentTypeSchemaStatus
        MssqlExtendedEventKind MssqlExtendedEventObservation MssqlObjectIdentity MssqlPlanFacts MssqlPlanStatistic
        PlanPageServerIo PlanPageServerIoIssue PlanPageServerMetric
    """.split()),
    "mysql": frozenset({"RuntimeDistributionExplanation.ts", "RuntimeDistributionReport.ts"}),
    "yugabyte": frozenset(name + ".ts" for name in """
        DocdbMetrics YugabytePlanFacts MemoryLimit NodeResource NodeResources ProcessMemory
        QueryTermination TerminationHistory TerminationReason
    """.split()),
    "clickhouse": frozenset({"ClickHouseOperatorShape.ts", "ClickHousePlanFacts.ts"}),
    "postgres": frozenset(name + ".ts" for name in """
        PostgresDataset PostgresQuestion
        PostgresFailureKind
    """.split()),
}
MODEL = PLAN_MODEL | frozenset(name + ".ts" for name in """
    AnsweredStatementKind
    Verification VerifiedFinding VerifyStatus
    MemoryGrantAdmission MemoryParticipantExplanation MemoryParticipantMechanism MemoryParticipantReference
    MemoryParticipantsReport
    Drift DriftItem DriftKind DriftPresence DriftSide
    Dashboard ItemKind Tile TileItem TileKey TileMetric TileStatus
    Digest DigestChanges DigestCounts DigestDay DigestDeadlockPattern DigestDeadlocks DigestDetail
    DigestFinding DigestIndexAdvice DigestIndexCreate DigestIndexDrop DigestMetric DigestQuery DigestTopQuery
    PlanBaseline
    AdviceGap AdviceList AdviceQuery AdviceTotals CandidateSource CleanupKind IndexAdvice IndexCandidate IndexCleanup MergedRequest TableAdvice UnjudgedAdvice
    TableAdviceKind
    NativeDefinitionReference StatementReferences NativeMeasurementKey RuntimeMeasurement RuntimeMetricKey RuntimeMetricUnit RuntimeMetric StatementCounter WaitMeasurement
    ExplainMode ResultSet SnapshotOptions StatementCheck
    ObservedWaitResource WaitResourceKind
    NativeValue OriginalName BeforeFix UnfinishedIndexOperation
    AttachedIndexPart MissingIndexPart MissingIndexParts PartitionKind PartOwner PresentIndexPart RelationName
    FileIoCounters FileSize FileSizeLimit
    StatementOrigin StatementTemporaryWork
    ConnectionOutcomeObservation NativeReplicationSample MeasurementValue CounterNature NativeCounterSample NativeCounterSet NativeFailureBatch CounterRatioGap CounterRatioIssue CounterRatioKind CounterRatioSupport NativeCounterRatio
    ReplicationCondition ReplicationEntry ReplicationField ReplicationFieldGroup
    ReplicationReference
    CounterUnit
    EngineFacts ProductFacts ServerInfo EngineAbilities Ability Capability MissingCapability
    CapabilityAction Platform CloudProvider ConnectionSecurityMode ConnectionSecuritySpec ConnectionReview ReviewedTlsMode
    BlockingRequestState FocusedRequestBinding FocusedRequestMembership
    SessionAction SessionIdFormat SessionLifecycle IndexState MaintenanceKind StatementMaintenance PartitionTail ConstraintValidation
    CleanupEvidence StatisticsFreshness EvidencePresentation Refusal Connect WaitSampling PlanningStep
    WriteLog ReadUnit WriteRows StatementMetrics Fix LimitedResource MeasuredLoad MeasurementScope WaitScope SignalScope FileKind
    CollectorNote SourceOutcome SourceState StateSourceCoverage UnreadAnswer UnreadCount UnreadLog UnreadLockWaits UnplacedAnswer MissingRight QueryMemoryGap UnlistedQueryMemory UnlistedReservations ClosedSource ClosedSources ListedTables OtherMember OtherMembers CostliestPart CallsWithoutEntry ActivityKey RequestCode CodeIdentity CodePhase NameLookup CodeContent ActivityScopeBasis BaselinePurpose BaselineReference CounterReading FailureKindsPart
    CaptureIdentity CaptureRevision ConfiguredConnectionIdentity DatabaseIdentity DatabaseLocation NativeActivityIdentity
    NativeIdentity NativePlanIdentity NativeQueryIdentity ScanReference SharedResourceIdentity SharedResourceKind
    Error ErrorCode ErrorDetail NamedRule StatementProblem LexError OutboxProblem DeliveryProblem CollectionStop
    CheckId ConnectionName FindingId MetricKey SourceId StoreKind Comparison ComparisonReason MeasurementContext
    MeasurementPeriod MeasurementSource ObservationWindow ResetMarker CountedFrom CounterStart SourceContinuity TelemetryInterval WorkloadKind LoggedFailure
    CountBaseline SizeBaseline Counter AuthKind Environment ScanRequestSummary PopulationIntent ComponentVersion
    NativeCatalogCounters NativeCatalogDefinition CatalogExpression OriginalDigest QueryHash PartitionExpiryFacts TableStorage StatisticsInfo ColumnInfo ForeignKey MissingIndex Setting QueryFamily ConstraintIssue ColumnHistogram
    ConstraintKind RequestEvidence NodeProgress NodeState Timeline TimelineSource NoRemoteReads PlanVariant QueryTrend Spread
    StatementCost StatementActivity RecordedTotals RecordedWaits
    FamilyBasis FamilyDifference FamilyMember OmittedMembers RecordedPeriod RecordedWork UnreadWork StatementFamily StatementId
    WorkExtent TextRules HeavyMeasure HeavyStatement HeavyWork ReadPart OmittedStatements RankedStatements CallPattern ComparedStatement ContendedTime ContendedWait LongestWaiter GrowingWork GrownDay CallsCompared FollowedAs FollowedStatement EarlierHours HourCompared RecordedShare SampledHour SampledTime ShareOf WorkMeasure CounterSet CounterScope PlanHistoryKind PeriodStats
    CheckInfo LockedCheck DashboardSignalSlot IndexAdviceRole PortableFinding PortableFindingFacts FindingStatement OriginalRow NativeValue Outlook FindingMessages
    RetainedFailureExplanation
    LocalizedText ReportText GenericSection SectionHeader SectionProvenance SectionStatus SectionSource SectionReason
    SectionBody SectionCell SectionValue SectionColumn SectionTable SectionEntry JobsSection JobEntryRow JobEntry JobEntryKind JobState JobExecutionStatus JobExecutionLabel JobExecutionLabelOrigin
    ChangeCaptureEntry ChangeCaptureEntryKind ChangeCaptureField
    CauseSubject TimeAtLimit
    FileIo FileReference FileScope FileWriteOperation FileIoContext IoAccounting UnlistedFiles SequenceCapacity CleanupHorizon
    CleanupBoundary CleanupExplanation CleanupMechanism CleanupReference CleanupReport
    StorageField StorageFileSummary
    OperationalCounter OperationalCounterKind ConnectionOutcomeAvailability ConnectionOutcomeMetricKind
    ConnectionOutcomeRate CompilationMemory
    ResourceLimitBasis ResourceMetricSample ResourceStatistic ResourceUnit
    ResourceMeasurement ResourceSample
    StoragePointRef
    SpaceUsage SpacePart
    IndexUsageScope
    ActivityCategory ActivityQuery ActivityReport WaitCategory WaitMechanismSummary WaitQuery WaitsReport
    WaitStat WaitSample WaitSampleCategory
    DatabaseFailure ErrorDiagnostic FailureClass HttpFailure IoFailure PressureReading SourceRefusal SwitchOn StorageCode
    ReadStep StepTime StoppedRead StoppedStatement TimeLimit RefusedAnswer ExpectedValue FoundValue ReadInterval
    CloudLimitKind CloudPoint CloudSeries CloudSignals CloudUnit ThrottleEpisode ThrottleKind
    PreparedEditorSql CapturedEditorQuery EditorPreview
    Summary WorkloadAssessment DailyWorkload StatementAssessment StatementSignal StatementMetric
    ParallelWorkerCounts StatementWorkBaseline
    ColumnSort SortDirection TablePreview TablePreviewOptions
    CheckAssessment CheckStatus PostureSnapshot
    AnalysisStage AnalysisExtension PipelineProvenance AnalysisOrigin CollectionProvenance AnalysisProvenance
    FixWithholdingBasis HistoryBasis PresentationAspect RefinementDecision RefinementOutcome
    EventKind EventSource EventAction EventTable EventLink ChangeRequest ChangeStatus PlanSwitch QueryChange WorkloadChange WorkloadDirection
    BlockingExplanation SourceNativeIntervalExplanation SourceConnectionExplanation
    ReadWorkExplanation ProviderReaderExplanation OriginalProbeResult ProbeOutcome
    JobAcquisitionReference JobExecutionKind JobExecutionPlacement JobExecutionSourceCoverage JobExecutionAssessment
    ChangeEvent Changes JobExecutionReference JobExecutionEvent JobExecution JobExecutionProjection
    StatementOutcomeCounts
    CollectedAnalysisLimit CollectedAnalysisLimitation LimitedPart CollectedQueryPopulation
    CollectedQueryInput CollectedQueryRuntimeTotals CollectedRuntimeTimeTotal
    CauseId CauseIdentity SubjectId
    PreparedTransaction DerivedDiagnosisCounts DerivedOutputGap EvidenceUse DerivedOutputCoverage DerivedOutputCoverageSet
    DerivedContextIssue DerivedCheckEvaluation DerivedInputRole DerivedCatalogTime DerivedCatalogProvenance
    DerivedDisplayContext DerivedGuidance DerivedAttributionStatus DerivedClaimKind
    DerivedParticipantRole DerivedPartKind DerivedSessionState DerivedTransactionStart DerivedObjectKind DerivedUnseen DerivedWaitBasis
    DerivedLockBasis DerivedPlanLink
    MetadataQueueIssue MetadataQueueHolder MetadataQueueAffected MetadataQueueStatus MetadataQueueCandidateActor
    OutputBlockingIssue OutputBlockingStatus
""".split())

PROTOCOL = frozenset(name + ".ts" for name in """
    ClientWait KnownClient EarlierMoments Moment Moments MomentTime
    RecoveryReaderEvidence RecoveryReaderRole
    MaintenanceClassification MaintenanceClassificationIssue MaintenanceDirection MaintenanceParticipation
    MaintenanceReference MaintenanceRelationIssue MaintenanceReport
    ActivityCaptureHeader DiagnosisRefusal DiagnosticAnalysisStatus DiagnosticCaptureDescription DiagnosticCheckpoint DiagnosticCheckpointPart
    DiagnosticLifecycle PagedCaptureHeader PagedSnapshotDescription
    DiagnosticRecoveryProof
    CaseLink Contended EarlierTexts EndedCase LongRequest LongRun LongRuns PausingRequest PollWatch RecordedCrowd RunKey SeenQueue ShortWaits SpokenFor StillRequest UnmeasuredWait UsualRun UsualRunOf WaitCrowd WaitHead WaitRecurrence WatchMark
    EarlierIncident EndedStatement NotFollowed Recurrence StatementPause StatementRecurrence AnsweredPart AnsweredSession KeptAnswer
    QueryHistoryDescription QueryHistoryPopulationBinding QueryHistoryPopulationBindingEntry QueryIdGeneration IntervalRecording PartlyRecorded
    SampleHistoryHeader SnapshotCaptureHeader SourceReadHeader StateSnapshotDescription TelemetryCollection
    NativeRuntimePopulation NativeRuntimePopulationCatalog
    NativeWaitMeaning QueryWaitSemantics WaitCaptureCoverage WaitCaptureState WaitDisposition
    StatementDistribution StatementCounterSample
    CounterName NoEarlier NumberKind PackedDistribution PackedEarlier PackedNumber PackedStatement StatementCounterBlock
    ShownStatements StatementPopulation StatementsSince UnlistedStatements
    ActivityBlockingStatus ActivityCondition ActivityDetailStatus ActivityPopulation ActivityProgress ActivitySnapshotDescription
    ActivityWaitClass ActivityWaitOwner BlockingObservation CountedWaiters TransactionWaitOwner UnknownWaitOwner UnnamedWaiters
    BlockingClosureDescription BlockingClosureStatus
    ConnectionSpec SshConfig ActivitySessionContext NativeBlockingOwnerContext NativeRelationLockEdge SessionProgressContext ActivityPoint PreviousRequest ActivityWait ActivityCounters CountedSessions RequestResourceCounters LockWait RetainedActualPlanRequest AskedChain AskedWait ChainMember EndedRequest WorkKind WorkName ChainAnswer ChainAnswers LockTaker HeldLock LockedObject HeldLockMode MissingPart AnswerPart MissingReason
    ReadConnectionAttempt ReadConnectionOutcome ReadConnectionPhase ReadConnectionStage ReadConnectionUse ReadConnectionWork
    ReadQueryMetrics ReadStopCount StatementTiming
    SampleHistoryDescription Session SessionActionOutcome SessionActionTarget SessionResourceUsage SessionStatementContext
    CollectionTarget CollectionSubject NativeReadContext ObservationReadContext SourcePartition DeliveryBacklog DeliveryEntry DeliveryPhase DeliveryTimes QuarantineCounts
    FailedPiece FailedStage MissingRead OutboxCaptureState OutboxLimits OutboxRecovery OutboxReplay QuarantinedCapture RestingPool SourceWorkState UnreadCause UnreadDatabase
    protocol/CapturedRead protocol/CollectionDescription protocol/Sample protocol/ObservationFrame protocol/Dataset protocol/DeclaredDataset
    protocol/Selection protocol/CollectionRequest protocol/CollectionRead protocol/SourceCompletion
    DeadlockEvent EventHistoryDescription ExportedRecord
    LocalResourceReadScope SharedResourceReadScope CollectionBudget TelemetryStream TelemetrySemantics RecipePurpose RecipeQualificationGap ConnectionTestKind SourceAdmissionRoute
    CollectionAdmissionRecord CollectionAdmissionStatus SavedAdmissionTarget ScanRecoveryRoute ScanRecoveryStatus
    CurrentRecoveryTarget RecoveryLabel RecoveryTransport
    CapturedRange CollectedFile CollectorConnectionOutcome DefinitionContentKind
    CollectedAnalysisRecord CollectedEvidenceContext CollectedResourceAnalysis CollectedEvidenceMetrics EvidenceGap EvidenceGapReason
    CollectedWindowInput CollectedWindowGap CollectedWindowSupersession CollectedComparisonGap
    protocol/PublishedDatabaseResourceFields protocol/PublishedResourcesFields PublishedResourceCoverage PublishedResourceCursor PublishedResourceGap
    PublishedResourcePosition PublishedResourceRequest PublishedResourceSelector PublishedResourceTime PublishedResourceWindow
    WarehouseArtifactGap WarehouseArtifactQuery WarehouseArtifactRecord protocol/WarehouseArtifactReportFields WarehouseArtifactScope
    WarehouseArtifactText WarehouseArtifactTextCursor WarehouseArtifactTextRead WarehouseCollectorTarget WarehouseDefinitionArtifact
    WarehouseFleetCursor WarehouseFleetFilter WarehouseFleetFreshness WarehouseFleetGap WarehouseFleetReport WarehouseFleetRequest
    WarehouseFleetRow WarehouseFleetRowTelemetry WarehouseFleetSharedGroup WarehouseFleetSort WarehouseFleetSummary
    WarehouseWindowComparison WarehouseWindowComparisonQuery WarehouseWindowGap UnreadCase UnreadReason WarehouseWindowQuery WindowPopulationComparison protocol/WarehouseWindowReportFields WarehouseWindowView WindowNativeClock WindowOriginal WindowWorkload
    DiagnosticAncestryRole WindowOriginalTime WindowRowTime WindowRowPlacement WindowPublishedRules
    IncidentAnalysisContext IncidentDatabaseSelector IncidentEvidenceAvailability IncidentEvidenceRelationship IncidentReadGap IncidentReadReport
    IncidentInterpretation OtherInterpretation
    CollectionManifest
    FleetCollectionEvent FleetGap FleetGapPage FleetGapReason FleetSummary FleetWork RefusedFollowup UntrackedSessions WorkTimes PoolRest RestReason
    MonitoringEnrollmentSummary MonitoringGap MonitoringGapReason MonitoringScheduleSummary
    ActivityMonitorEvent ActivityMonitorOptions ActivityMonitorSummary
    IncidentHistoryEntry IncidentHistoryEvidence IncidentHistoryProvenance IncidentHistoryReport
    WaitCounterEntry WaitCounterIssue WaitCounterReport
    WaitCounterObservation WindowWaitDelta WindowWaitInterval
    ActivityPolicy IntervalDiscoveryRequest MonitoringPolicy protocol/FleetInventoryFields protocol/FleetScheduleFields
    protocol/FleetTargetFields IntervalDiscoveryPage protocol/ScheduledCollectionFields
    ConnectionOutcomeReference ConnectionOutcomeMetric ConnectionOutcomeEntry ConnectionOutcomeReport
    CurrentRequestWorkEntry CurrentRequestWorkReport
    SessionCensusField SessionCensusEntry SessionCensusReport SessionClientGroupKey SessionCensusClientGroup
    MaintenanceProgressEntry MaintenanceProgressReport MaintenanceProgressSnapshot
    ReplicationPressurePoint ReplicationPressureTrigger
    ReplicationReport
    SessionCensusClientGroups SessionClientDatabase RecentClientPopulationCoverage SessionCensusRecentClients
    DerivedDiagnosisDescription DerivedFindingAssessment DerivedFindingEvaluations DerivedFindingScope
    DerivedInputReference DerivedLeftOut CatalogFamily DerivedChangeEvaluation DerivedChange
    DerivedIncidentMessages IncidentEvidenceMessages DiagnosticInputIneligibility
    CommitPipelineContextBinding CommitPipelineCounter CommitPipelineCounterKind CommitPipelineCoverage
    CommitPipelineIncrease CommitPipelineInterval CommitPipelineIntervalGap CommitPipelineIntervalIssue
    CommitPipelineIntervalMechanism CommitPipelineIntervalScope CommitPipelineIntervalValue
    CommitPipelineOriginal CommitPipelineProducerActor CommitPipelineReport CommitPipelineStage
    WindowActivityPoint
    NativeRetainedPlan PlanDefinition QueryDefinition
    SourceReadStageState SourceReadStage SourceReadStages
    CollectedWindowComparison CollectedQueryWindowAnalysis CollectedWindowSection
    BuiltinRecipeSafety RecipeAdmission ReadUse RecipeCostReceipt RecipeDescriptor RecipeExecutionAdmission
    RecipeSubject
    AttemptPurpose CollectorCaptureOutcome CollectorConnectionDescription CollectorConnectionNativeLink
    CollectorConnectionObservation CollectorConnectionOriginalEvidence
    LiveShortage MemoryQueue QueryMemory Told ArchiveRootRead DamagedRows FailedWork ReadLacks Recorded UnseenEnd DiagnosticRevision EpisodeHistory EpisodeRevision SecondaryReader SecondaryRecoveryPoint
    ProviderReadCoverage ProviderReadDisposition ProviderReadGap ProviderSetupAccounting
    SourceObservation
    ActivityRequestFocus ActivityWaitFocus
    SettingObservation SettingNature SettingDefaultSource
    BlockNode BlockingChain Blocking
    ActivityBlockingFocusResult
    FocusedRequestResult
    SnapshotSelectionFocus SchedulerSnapshot StatementEstimate
    QueryProgress
    ReadableSecondaryRecoveryReport
    CollectionSelection SnapshotInput
    RecordedRead
    CachedPlanReport CachedPlanEntry CachedPlanLimit CachedPlanLimitation CachedPlanPayload
    ProviderReadKind ProviderReaderDisposition ProviderFactoryOutcome ProviderFactorySpan
    ProviderReadFailure
    ReadLoads ReadWorkMetrics ReadWorkSummary
    ProviderReaderSummary ProviderAcquisitionSummary
    CollectedQueryAnalysis CollectedQueryAnalysisResult
    DiagnosticScope DiagnosticPopulation
    OutputBlockingDependency OutputBlockingCase OutputBlockingEvidence OutputBlockingReport
    MetadataQueueCascade MetadataQueueEvidence MetadataQueueReport
    CapturedReadRef CapturedStreamRows CapturedPosition CapturedRecordReference CapturedSnapshotOrigin
    CapturedSnapshotPosition BlockingReport MaintenanceBlockingReport
    StatementWorkReport StatementWorkEntry TemporaryWorkExplanation
    CapturedSnapshotRead
    QueryHistoryFragment CapturedQueryHistoryRow CapturedQueryHistoryRead DiagnosticInputQualification
    RetainedFailureReport
    WaitCounterSnapshot
    DerivedParticipants DerivedParticipant DerivedActor DerivedSighting DerivedSightingWait DerivedTransaction
    DerivedHolding DerivedInnerLock DerivedSmallHolders DerivedEndCount HeldAmount HeldUnit
    DerivedWaitEdge DerivedWaitResource DerivedWaitBlocker DerivedSharedWait DerivedWaitCount DerivedParticipantStatement DerivedStatement DerivedEarlierText
    DerivedStatementIdentity DerivedHistoryMatch DerivedHistoryPlan DerivedStatementSupport DerivedStatementProof
    DerivedWhen DerivedRolesAt DerivedRelation DerivedReason DerivedUnprovenAt
    DerivedNarrowing DerivedUnproven ResponsibleStatement ResponsiblePart DerivedPartProof
    DerivedCase DerivedClaim DerivedConfidence DerivedImpact DerivedMachines DerivedWaiting DerivedEarlierAnswer
    DerivedAnswerKind ListedMember ListedRing ListedStatements RankedAnswer RankedAnswers RankedStatement EvidenceOrigin
    DerivedIncident
    SourceReadExecutionScope
    DerivedFinding
    DerivedDiagnosis
    DiagnosticAnalysisIssue MissingIdentity DiagnosticAttemptReceipt DiagnosticInvestigationEvent
    DiagnosticInvestigationOutcome
    RecipeCostScope
    StatementCounterSnapshot
    ObjectDefinitionRecord
    SourceAcquisitionSeal CapturedSourceAcquisition SourceOverheadCaptureSummary SourceOverheadReport
    CollectedSourceOverheadAnalysis HistoricalSourceOverhead
    ProviderAcquisitionReport ObservedProbeAttempt ObservedScanAttempt
    DiagnosticReport
    HeadKind
    ConnectionSecurity ConnectionSecurityInfo
    SaveWarehouseConnection WarehouseAnalysisLimitations WarehouseAwsProfile WarehouseAzureProfile
    WarehouseConnectionInfo WarehouseConnectionRef WarehouseConnectionSettings WarehouseEndpoint WarehouseRecovery
    WindowEngineReport WindowJobsPoint WindowMemoryGrantKind WindowMemoryGrantPoint WindowReplicationPoint
    RecipeQualificationState SessionActionRequest SessionActionRoute ResourceDiscoveryRequest
    ReadableSecondaryRecoveryAnswer NativeReadSettlement
    protocol/CollectionResourceFields protocol/OutboxEntryFields protocol/OutboxStatusFields
    protocol/RecipeQualificationSummaryFields protocol/WarehouseIncidentViewFields
""".split())


WORKSPACE = frozenset(name + ".ts" for name in """
    AgentAccess ApprovalOutcome ApprovalRequest AuditEntry AuditOutcome
    Catalog CatalogColumn CatalogTable ConnectionInfo ConnectionSaveWarning ConnectionSettings
    DeviceCodePrompt EventLog EventsRequest ImportCandidate ImportSelection ImportSkipReason ImportSource
    Mark NewConnection ParsedConnection PopulationReports ReportSummary SaveQuery SavedQuery SignInEvent SkippedImport
    ImportedNativeEvents NativeLogAnalysis NativeLogArtifact NativeLogFormat
""".split())
CLOUD = frozenset({"Cloud.ts", "DiscoveredDatabase.ts", "DiscoveryResult.ts", "discovery.json"})
CORE_REPLIES = frozenset({
    "PublishedDatabaseResource.ts", "PublishedResources.ts", "WarehouseArtifactReport.ts", "WarehouseWindowReport.ts",
    "FleetInventory.ts", "FleetSchedule.ts", "FleetTarget.ts", "ScheduledCollection.ts",
    "WarehouseIncidentView.ts", "RecipeQualificationSummary.ts", "CollectionResource.ts",
    "OutboxEntry.ts", "OutboxStatus.ts",
})

# Concrete Rust reply instantiations reached by recursive Core exports. Protocol owns the public
# generic signatures. Check the specialization itself so a different shape cannot hide in a shadow.
CONCRETE_SHADOWS = {
    "CollectionManifest": {
        "Request": (
            "CollectionRequest<CollectionSelection<NativeDataset, "
            "ActivityPoint<ActivitySessionContext<SessionNativeContext> | null, NativeLockEvidence>, "
            "EngineFact, SourceReadFocus, SourceReadExecutionScope>>"
        ),
        "Investigation": "DiagnosticInvestigationLineage",
        "Description": "CollectionDescription", "ReadMetrics": "ReadWorkMetrics<NativeSessionReadWork>",
    },
    "WarehouseArtifactRecord": {"Plan": "Plan", "WarehouseDefinitionArtifact<Plan>": "WarehouseDefinitionArtifact"},
    "WarehouseDefinitionArtifact": {"Plan": "Plan"},
    "WindowOriginal": {"Collection": "TelemetryCollection"},
    "WindowWorkload": {
        "Analysis": (
            "CollectedQueryWindowAnalysis<Workload<Plan, QueryCosts, PlanVariant<PageServerReadSummary>, "
            "WaitStat<string>>, Finding, JobExecutionIdentity>"
        ),
    },
}

# The scratch tests use the same test executables that Cargo runs. Each stage gets its own fresh
# output directory. Model, Protocol and Roster already provide nonrecursive canonical writers.
WRITERS = {
    "model": ("culprit-model", ("write_model_typescript_when_requested", "the_app_formats_numbers_as_this_module_does")),
    "protocol": ("culprit-protocol", ("export_protocol_declarations",)),
    "roster": ("culprit-portable-roster", ("export_roster_bindings",)),
    "plans": ("culprit-plans", ("::export_types",)),
    "mssql": ("culprit-mssql-portable", ("export_bindings_",)),
    "mysql": ("culprit-mysql-portable", ("export_bindings_",)),
    "yugabyte": ("culprit-yugabyte-portable", ("export_bindings_",)),
    "clickhouse": ("culprit-clickhouse-portable", ("export_bindings_",)),
    "postgres": ("culprit-postgres-portable", ("export_bindings_",)),
    "postgres-family-knowledge": ("culprit-postgres-family-knowledge", ("bindings::export_engine_declarations",)),
    "postgres-knowledge": ("culprit-postgres-knowledge", ("bindings::export_engine_declarations",)),
    "yugabyte-knowledge": ("culprit-yugabyte-knowledge", ("bindings::export_engine_declarations",)),
    "clickhouse-knowledge": ("culprit-clickhouse-knowledge", ("bindings::export_engine_declarations",)),
    "mssql-knowledge": ("culprit-mssql", ("bindings::export_engine_declarations",)),
    "mysql-knowledge": ("culprit-mysql-knowledge", ("bindings::export_engine_declarations",)),
    "sqlite-knowledge": ("culprit-sqlite-knowledge", ("bindings::export_engine_declarations",)),
    "core": ("culprit-core", ("export_bindings_", "export_source_catalog")),
    "core-replies": ("culprit-core", ("export_composed_reply_types",)),
    "workspace": ("culprit-workspace", ("::export_types",)),
    "cloud": ("culprit-cloud", ("export_discovery_bindings",)),
}
OWNER_ENV = {
    "model": "CULPRIT_MODEL_EXPORT_DIR",
    "protocol": "CULPRIT_PROTOCOL_EXPORT_DIR",
    "roster": "CULPRIT_ROSTER_EXPORT_DIR",
    "postgres-family-knowledge": "CULPRIT_POSTGRES_FAMILY_KNOWLEDGE_EXPORT_DIR",
    "postgres-knowledge": "CULPRIT_POSTGRES_KNOWLEDGE_EXPORT_DIR",
    "yugabyte-knowledge": "CULPRIT_YUGABYTE_KNOWLEDGE_EXPORT_DIR",
    "clickhouse-knowledge": "CULPRIT_CLICKHOUSE_KNOWLEDGE_EXPORT_DIR",
    "sqlite-knowledge": "CULPRIT_SQLITE_KNOWLEDGE_EXPORT_DIR",
    "mssql-knowledge": "CULPRIT_MSSQL_KNOWLEDGE_EXPORT_DIR",
    "mysql-knowledge": "CULPRIT_MYSQL_KNOWLEDGE_EXPORT_DIR",
}
RECURSIVE_REFERENCES = {
    "core": {"core-replies", "model", "plans", "protocol", "roster", *NATIVE_PLAN,
             *(owner for owner in WRITERS if owner.endswith("-knowledge"))},
    **{owner: {"model", "roster"} for owner in NATIVE_PLAN},
}


def binding_owners():
    """The published file set is independent of the current UI directory."""
    manifest = ROOT / "dev/generated-bindings-core.txt"
    names = [name for line in manifest.read_text(encoding="utf-8").splitlines()
             for name in line.partition("#")[0].split()]
    if len(set(names)) != len(names):
        raise ValueError(f"{manifest}: repeated file")
    return {
        "core": frozenset(names),
        "postgres-family-knowledge": frozenset(name + ".ts" for name in """
            BackendSample MaintenanceCommand
        """.split()),
        "postgres-knowledge": frozenset(name + ".ts" for name in """
            HypertableChunk HypertableStorage PostgresCleanupPin PostgresFact
            PostgresErrorInterval PostgresErrorReading
            PostgresRecoveryEndpoint PostgresRecoveryProcess
            PostgresRecoveryRelationEdge PostgresRelationLockMode PostgresRelationLockTag PostgresLockPoint PostgresLockBlocker
            PostgresSettingsAcquisition PostgresSettingsAcquisitionGap PostgresSettingsAdviceLimit
            PostgresSettingsContext PostgresSettingsFormat PostgresSettingsRead
            PostgresSubtransactionCache PostgresTransactionMetadata
            TimescaleHistoryIdentity TimescaleErrorIdentity TimescaleExecutionDiagnostics TimescaleRunIdentity TimescaleRunDiagnostics
            TransactionMetadataAnswer TransactionMetadataReport
            PostgresSlotLoss PostgresDiagnosticIncident PostgresIncidentFamily PostgresOriginalCondition PostgresDiagnosticSignal TransactionMetadataWait PostgresSlruChange PostgresSlruChangeGap PostgresSlruCounterChange PostgresSlruCounters PostgresSlruKind
            PostgresPrerequisite PostgresAnswer TransactionMetadataContinuation
            FreezeAge PostgresAnalyzeProgress PostgresClusterProgress PostgresCopyCommand
            PostgresCopyIo PostgresCopyProgress PostgresIndexBuildProgress PostgresIndexBuildWait
            PostgresIndexWaitPhase PostgresLogDeadlock PostgresLogDeadlockProcess
            PostgresLogDeadlockResource PostgresLogFailureObservation
            PostgresReplicationGauge PostgresMaintenanceProgressObservation PostgresMaintenanceWork PostgresRecoveryConflictKind PostgresReplicationError PostgresSubscriptionConflict
            PostgresVacuumProgress RecoveryConflictChange RecoveryConflictDeltaGap RetentionCoverage
            RetentionHorizon RetentionObservation RetentionQueryContext RetentionQueryRelationship
            RetentionSnapshot RetentionSourceCoverage RetentionTransactionContext
        """.split()),
        "yugabyte-knowledge": frozenset(name + ".ts" for name in """
            DocdbIndex DocdbTable DocdbStatementMetrics StatementRetryCounts YsqlIndexBuildProgress YsqlMaintenanceProgressObservation
            YsqlStorageOperation YugabyteDiagnosticIncident YugabyteIncidentFamily YsqlStorageRequest YsqlTerminationObservation YugabyteFact
            YugabyteReport YugabyteReportKind
        """.split()),
        "clickhouse-knowledge": frozenset({"clickhouse-observation-sources.json"} | {name + ".ts" for name in """
            ClickHouseActivityMinute ClickHouseAsyncInsert ClickHouseCountedFailures ClickHouseCurrentRequestWorkObservation
            ClickHouseDiskSpace ClickHouseDistributedQueue ClickHouseDistributedRegression
            ClickHouseExecution ClickHouseExecutionPressure ClickHouseFailure ClickHouseIncident
            ClickHouseInvestigation ClickHouseMerge ClickHouseMutation ClickHouseNodeMinute
            ClickHouseNodePressure ClickHouseObservation ClickHousePartEvent ClickHousePartLimit ClickHousePartRetention
            ClickHouseParts ClickHousePartsMinute ClickHousePlanComparison ClickHousePopulation
            ClickHousePostponement ClickHousePressureEvent ClickHousePressureMetric
            ClickHouseProcessInterval ClickHouseQueryFamily ClickHouseQueryResources ClickHouseQuerySample
            ClickHouseReplica ClickHouseReplicationTask ClickHouseRequestIdentity ClickHouseViewEvent
            ClickHouseWorkerExecution ClickHouseWorkerPoolMinute ClickHouseWorkerPoolWindow ClickhouseFact
            ClickHouseOriginalCondition ClickhouseCondition ClickhouseConditionFamily
        """.split()}),
        "mssql-knowledge": frozenset(name + ".ts" for name in """
            EndedRun FinishedRuns LastRun MemoryRequests MssqlStatementPlan NamedStatement StatementShare TemporaryShare
            PageDamage SuspectPage SuspectPageRow SuspectPagesScope MssqlTableIndexOperation
            MssqlRecoveryEndpoint MssqlRedoRequest

            RetainedPlanProvenance MssqlCachedDefinition MssqlCachedPayload MssqlModuleParameters MssqlParameterContextProof MssqlRelationalInputBinding MssqlRelationalInputProof MssqlRetainedPlanDefinition
            ExecutionGrantObservation ExecutionGrantQueue ExecutionGrantResourceObservation ExecutionGrantState MssqlStoredTempdbDataLimits MssqlWorkloadGroupTempdbObservation RequestGrantAssociation RequestMemorySnapshot
            TaskRequestCheck TaskRequestContext TaskRequestState TaskSpaceObservation TaskSpaceSnapshot
            MssqlWorkerRequest MssqlWorkerStarvationPoint MssqlWorkerBinding MssqlWorkerTask MssqlWorkerWait RequestWorkers WorkerContribution WorkerContributionKind WorkerBlockingContribution WorkerStarvationEvidence WorkerStarvationReport
            CompilerWaiterObservation MssqlDiagnosticReport MssqlIncidentFamily MssqlDiagnosticIncident MssqlDiagnosticSignal MssqlOriginalCondition MssqlConditionFamily
            ContentionBaseline EscalationBaseline MssqlSnapshotFacts
            CachedRuntimeRead CachedRuntimeReadOrigin
            StatementGrantSnapshot
            PhaseSessionWork ReadPhaseAccounting MssqlQualificationReadWork
            CurrentExecutionPrerequisite MssqlPrerequisite MssqlAnswer
            MssqlDiagnosticFocus
            RecordedChangeCaptureHistories
            CompilationSnapshot CompilerAdmissionSnapshot CleanupSnapshot StorageRead StorageSample StoragePoint
            MssqlPageTaskWait PageIndexOperationRelation PageIndexOperations PageReadOnce PageWaitAddress PageWaitRecheck PageWaitResolution PageWaitObservation PageWaitSnapshot
            MssqlPageTaskHolder MssqlPageTaskHolderPoint PageTaskHolderObservation
            MssqlPageWritePlanProof PageWaitWriterCandidate PageWaitWriterObservation
            CurrentExecutionProfileEvidence ExecutionInputRows ExecutionInputRowsUnavailable ExecutionProfileAvailability ExecutionProfileNodeEvidence ExecutionProfileThreadEvidence ExecutionTaskContext ExecutionTaskWaitKind ExecutionThreadRange MssqlCurrentExecutionProfilePoint MssqlExecutionOperator MssqlExecutionOperators MssqlExecutionOperatorsUnavailable MssqlExecutionProfiles MssqlExecutionProfilesUnavailable MssqlExecutionRelationalInputs MssqlOperatorThreadCounters MssqlOperatorThreadProfile MssqlParallelExchangeWait MssqlSelectedWorkerPoint MssqlSelectedWorkers OutputRowsSoFar ParallelOperatorContext ParallelOperatorContextGap ParallelOperatorObservation
            CompilationBaseline CompilationCounterPoint CompilationAdmissionReport PageWaitWriterRequest
            MssqlReadableResourceHistory MssqlReadableResourceLimitation MssqlResourceReplicaRole
            MssqlCurrentPlanUnavailable MssqlCurrentRequestPlan MssqlCurrentRequestWork MssqlCurrentRequestWorkObservation
            MssqlSessionReadWork
            MssqlSessionReadInterval MssqlSessionReadPoint NativeReadOwnerBinding NativeReadWorkIssue NativeReadWorkState NativeSessionIntervalSummary NativeSessionReadSummary
            MssqlAgentJobActivity MssqlAgentJob MssqlAgentStep ReportedMssqlAgentStep MssqlAgentHistory MssqlAgentContextBound MssqlAgentSession MssqlAgentService MssqlAgentContext MssqlAgentObject MssqlAgentAccess MssqlAgentCapability MssqlAgentAvailability MssqlAgentVisibility MssqlAgentMetadataRecheck MssqlAgentJobsMetadata
            AgentHistoryIdentity AgentActiveIdentity AgentActiveTime AgentHistoryTime AgentExecutionDiagnostics AgentRunIdentity AgentRunTime AgentRunDiagnostics
            CompileHistory MssqlCompilationStage MssqlCompilationTimings MssqlQueryCompilation
            StatementGrantStatistics
            CacheEntryMemoryFocus CacheEntryStatement CacheKeyAttribute MssqlCacheEntryMemory
            CachedStatementContext CachedRuntimeMetric CachedCounterDistribution CachedStatementRuntime
            MssqlPoolCurrentAuthority MssqlPoolCurrentPoint MssqlPoolNativeMember MssqlPoolNativeLimitation MssqlPoolNativeScope MssqlPoolNativeAuthority MssqlPoolSettingsMembership MssqlPoolSettingsPoint
            MssqlDatabaseFile StorageFileSizeBasis
            MssqlOperationalSpace SpaceAllocation SpaceAllocationKind StoragePopulation PlanCacheUse
            NativeTuningRecommendation NativeForcedPlan NativeQueryHint TuningPlanStatistics
            DatabasePropertiesObservation DatabasePropertiesRead DatabasePropertyCode DatabasePropertyCodeKind DatabasePropertyState MssqlDatabaseReplicaRole MssqlDatabaseReplicaRoleSource MssqlDatabaseReplicaRoleUnavailable
            MssqlInstanceResourceObservation MssqlInstanceSchedulerPoint MssqlInstanceMemoryPoint MssqlPendingIoPoint MssqlIoWaitPoint InstanceResourceRead
            MssqlFact MssqlReport MssqlReportKind
            PageTaskHolderFocus PageWaitWriterFocus
            BlockingStatements ActivityCompilationAdmissionFocusResult ActivityRequestMemoryFocusResult ActivityWaitFocusResult
            ChangeCaptureReports

            MssqlCdcData MssqlCdcError MssqlCdcObservation MssqlCdcPermission MssqlCdcScanSession
            MssqlCdcStatus MssqlChangeFeedAvailability MssqlChangeFeedData MssqlChangeFeedError MssqlChangeFeedObservation
            MssqlChangeFeedScanSession MssqlCleanupHorizon MssqlCleanupTransaction MssqlFullTextPopulation
            MssqlPersistentVersionStore MssqlTableMemory MssqlVersionCleanupSweep

            QueueKind QueueSample

            MssqlReport MssqlReportKind
            MssqlRequestExecution MssqlSessionTransaction MssqlSessionContext MssqlSessionTimeTokens MssqlIdleSessionConnection
            MssqlSettingsFormat
            MssqlActivityLock MssqlBlockingSessionPoint MssqlLockTransaction MssqlObjectLockAvailability MssqlObjectLockBlocker MssqlObjectLockMode MssqlObjectLockPoint MssqlObjectLockResource MssqlObjectLockWaitEdge
            IndexContention IndexEscalationCounts IndexLockCounts MssqlIndexExt MssqlTableExt
            DefaultGenerator MssqlCatalogObject MssqlCheckConstraint MssqlColumnDefinition MssqlColumnstoreColumn
            MssqlColumnstoreConfiguration MssqlDmlTrigger MssqlForeignKey MssqlForeignKeyAction MssqlForeignKeyColumn
            MssqlFullTextChangeTracking MssqlFullTextIndex MssqlIndexConfiguration MssqlIndexCounter MssqlIndexIdentity
            MssqlIndexOperations MssqlIndexSnapshot
            MssqlIndexedViewCatalog MssqlMissingIndexSnapshot MssqlPartitionBoundary MssqlPartitionCompression MssqlStatisticsSnapshot
            MssqlStoredIndexOptions MssqlTableFullText MssqlTableSizeSource MssqlTableSnapshot MssqlTableStorageConfiguration
            MssqlTableTemporalConfiguration
            MssqlBackupHistoryObservation


            MssqlColumnstoreRowgroup
            MemoryFailureJsonDocument MemoryFailureJsonQualification MemoryFailureSnapshot MssqlOutOfMemoryObservation
            CurrentExecutionProfileAnswer CurrentExecutionProfileReport OutputGrantRetentionAnswer WorkerStarvationAnswer
            RelationalInputAnswer RelationalInputGap RelationalInputSelection
            QueryCompilationAnswer QueryCompilationGap QueryCompilationSelection
            RecentCompilation RecentCompilationsAnswer LogRateAnswer LogRateLimit
            CachedStatementLocator SelectedStatement StatementDefinitionsAnswer
            TemporaryResourceAnswer TemporaryResourceContribution TemporaryResourceMechanism
            ConfiguredLogRateLimits ConfiguredLogRateRead
            HyperscaleLogComponent

            MssqlHyperscaleReplica MssqlManagedInstanceResourceHistory
            MssqlManagedInstanceResourceSample MssqlReplicationScope
            AvailabilityGroupContext AvailabilityReplicaContext AvailabilityReplicaSample GeoReplicationSample
            MssqlAzureReplicaState MssqlReplicaDatabaseProgress
        """.split()),
        "mysql-knowledge": frozenset(name + ".ts" for name in """
            MysqlReport MysqlReportKind IndexPart
            GaleraOrigin GaleraReport GroupReplicationOrigin GroupReplicationReport
            MysqlCurrentRequestWorkObservation MysqlCurrentRequestWork
            MysqlStageEvent MysqlStageObservation MysqlStageUnavailable
            MysqlSessionContext MysqlSettingsFormat MysqlStatusReading MysqlConnectionRefusalInterval
            MysqlDigestReading MysqlChannelFailure MysqlDiagnosticIncident MysqlIncidentFamily MysqlVerdict MysqlOriginalCondition MysqlDigestRegression
            ReplicationMemberCondition ReplicationMemberCounters ReplicationMemberIdentity ReplicationMemberInterval ReplicationMemberReading
            GroupListRead GroupMemberLoss GroupMemberLog MemberLogAnswer MemberLogEntry MemberLogEvent
            MysqlQuestion MysqlPrerequisite MysqlAnswer MetadataLockContextAnswer MysqlDataset
            MetadataLockContextDescription MetadataQueueCandidate MysqlMetadataLockAvailability MysqlMetadataLockOrigin MysqlMetadataLockPoint
            MysqlMetadataLockResource MysqlMetadataLockTicket MysqlMetadataTransactionEvent
            MysqlErrorLogObservation SessionMemoryContext SessionMemoryObservation SessionMemorySnapshot
            MysqlFact MysqlEventsMetadata
            MysqlScheduledEvent MysqlEventCatalogLayout MysqlEventStatus MysqlEventType MysqlEventSchedulerSetting
            EventStartIdentity EventLocalTime EventRunIdentity EventRunTime
            MysqlReplicationGauge GroupMemberName MysqlGroupMember MysqlGroupReplicationMetadata MysqlGroupReplicationPoint
            MysqlGroupStatistics
            ClusterHealth GroupMember RecentPause MariadbGaleraMetadata MariadbGaleraPoint InnodbPurgeBacklog InnodbPurgeReading
            InnodbWait InnodbWaitInterval InnodbWaitReading
        """.split()),
        "sqlite-knowledge": frozenset({"BrokenForeignKey.ts", "BrokenForeignKeys.ts", "SqliteFact.ts",
                                       "SqliteFileHealth.ts"}),
        "core-replies": CORE_REPLIES,
        "roster": ROSTER,
        "model": MODEL | {"format-cases.json", "serde_json/JsonValue.ts"},
        "protocol": PROTOCOL,
        "plans": PLANS,
        **NATIVE_PLAN,
        "workspace": WORKSPACE,
        "cloud": CLOUD,
    }


def files_in(directory):
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError(f"{directory}: expected a bindings directory")
    files = set()
    for path in directory.rglob("*"):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError(f"{path}: expected an ordinary binding or directory")
        if path.is_file():
            files.add(path.relative_to(directory).as_posix())
    return files


def read_binding(directory, name):
    contents = (directory / name).read_bytes()
    if name.startswith("protocol/") and name.endswith(".ts"):
        # Keep the canonical Protocol formatting used for the published nested signatures.
        contents = b"\n".join(line.rstrip(b" \t") for line in contents.split(b"\n"))
    return contents


def find_owners(ownership):
    owners = {}
    for owner, names in ownership.items():
        for name in sorted(names):
            if not re.fullmatch(r"(?:[\w-]+/)*[\w-]+\.(?:ts|json)", name, re.ASCII):
                raise ValueError(f"{owner}: invalid binding path: {name}")
            if name in owners:
                raise ValueError(f"{name}: shared binding ownership ({owners[name]}, {owner})")
            owners[name] = owner
    return owners


def declaration(data, stem):
    return re.search(rb"^export type " + stem.encode() + rb"(?P<params><[^>\n]*>)? = (?P<body>.*)\n\Z",
                     data, re.MULTILINE | re.DOTALL)


def is_recursive_shadow(name, data, canonical, owner):
    if not name.endswith(".ts"):
        return False
    if data == canonical:
        return True
    stem = PurePosixPath(name).stem
    exported = declaration(data, stem)
    public = declaration(canonical, stem)
    if exported is None or public is None:
        return False
    # The lower model references these roster schemas by name, and ts-rs writes self aliases
    # when following the references. The roster alone composes the actual public declarations.
    if owner == "roster" and stem in {"DatabaseProduct", "Engine", "Plan", "PlanRule"}:
        return exported["params"] is None and exported["body"] == f"{stem};".encode()
    if owner == "model" and stem in {"ObservationWindow", "SourceId"}:
        # The protocol-era aliases describe the same fields under their original comments.
        return exported.groupdict() == public.groupdict()
    if owner != "protocol" or stem not in CONCRETE_SHADOWS or exported["params"] or not public["params"]:
        return False
    body = public["body"].decode("utf-8")
    substitutions = CONCRETE_SHADOWS[stem]
    pattern = r"(?<!\w)(?:" + "|".join(re.escape(key) for key in sorted(substitutions, key=len, reverse=True)) + r")(?!\w)"
    body = re.sub(pattern, lambda match: substitutions[match[0]], body)
    return exported["body"] == body.encode("utf-8")


def staged_bindings(stages, ownership):
    roots = [directory.resolve() for directory in stages.values()]
    for index, first in enumerate(roots):
        if any(first.is_relative_to(second) or second.is_relative_to(first) for second in roots[index + 1:]):
            raise ValueError("the export directories must be disjoint")
    if stages.keys() != ownership.keys():
        raise ValueError("export directories and declared writers must match")
    owners = find_owners(ownership)
    result = {}
    extra_files = {}
    for owner, required in ownership.items():
        directory = stages[owner]
        available = files_in(directory)
        if missing := required - available:
            raise ValueError(f"{owner}: missing owned bindings: {', '.join(sorted(missing))}")
        extra_files[owner] = available - required
        for name in sorted(required):
            data = read_binding(directory, name)
            if name.endswith(".ts") and len(re.findall(rb"^export (?:type|interface|enum|const) ", data, re.MULTILINE)) != 1:
                raise ValueError(f"{owner}: expected one TypeScript declaration: {name}")
            result[name] = data
    # Only recursive ts-rs writers can have shadows. A known owner and an identical or
    # mechanically explainable declaration are required before discarding a recursive copy.
    for owner, names in extra_files.items():
        for name in sorted(names):
            original = owners.get(name)
            if original not in RECURSIVE_REFERENCES.get(owner, ()):
                raise ValueError(f"{owner}: unexpected binding: {name}")
            if not is_recursive_shadow(name, read_binding(stages[owner], name), result[name], original):
                raise ValueError(f"{owner}: conflicting binding: {name} (owned by {original})")
    return result


def compare_bindings(reference, bindings):
    existing = files_in(reference)
    names = bindings.keys()
    drift = {
        "missing from app/src/gen": names - existing,
        "obsolete in app/src/gen": existing - names,
        "changed in app/src/gen": {name for name in names & existing if (reference / name).read_bytes() != bindings[name]},
    }
    errors = [f"{kind}: {', '.join(sorted(paths))}" for kind, paths in drift.items() if paths]
    if errors:
        raise ValueError("binding drift:\n" + "\n".join(errors) + "\nRun python3 -B dev/generated_bindings.py --write.")


def publish_bindings(reference, bindings):
    # Validate the old tree before moving it. Stage on the same filesystem as the checked-in
    # directory, and preserve the original if publishing the new directory fails.
    exists = reference.exists()
    if exists or reference.is_symlink():
        files_in(reference)
    staging = Path(tempfile.mkdtemp(prefix=".bindings-", dir=reference.parent))
    old = staging / "previous"
    published = False
    try:
        output = staging / "current"
        output.mkdir()
        for name, data in bindings.items():
            target = output / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        if exists:
            reference.rename(old)
        try:
            output.rename(reference)
            published = True
        except OSError:
            if exists:
                old.rename(reference)
            raise
    finally:
        if published or not old.exists():
            shutil.rmtree(staging)


def test_executables():
    packages = sorted({package for package, _ in WRITERS.values()})
    command = ["cargo", "test", "--locked", "--lib", "--no-run", "--message-format=json"]
    for package in packages:
        command.extend(("-p", package))
    expected = {package.replace("-", "_"): package for package in packages}
    executables = {}
    with subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, text=True, encoding="utf-8") as process:
        for line in process.stdout:
            message = json.loads(line)
            if message["reason"] == "compiler-message":
                if rendered := message["message"].get("rendered"):
                    print(rendered, end="", file=sys.stderr)
            if message["reason"] != "compiler-artifact" or not message.get("executable"):
                continue
            target = message["target"]["name"]
            if target not in expected or not message["profile"]["test"]:
                continue
            package = expected[target]
            binary = Path(message["executable"])
            if package in executables and executables[package] != binary:
                raise ValueError(f"{package}: Cargo reported two test executables")
            executables[package] = binary
        if status := process.wait():
            raise subprocess.CalledProcessError(status, command)
    if missing := set(packages) - executables.keys():
        raise ValueError(f"Cargo did not build writers for: {', '.join(sorted(missing))}")
    return executables


def recursive_tests(executable, filters, env):
    listing = subprocess.check_output(
        [executable, "--list", "--format", "terse", *filters], cwd=ROOT, env=env, text=True,
    )
    tests = [line.removesuffix(": test") for line in listing.splitlines() if line.endswith(": test")]
    if not tests or len(set(tests)) != len(tests):
        raise ValueError(f"{executable}: expected distinct recursive binding tests")
    return tests


def merge_recursive_exports(destination, stage, writer, origins):
    for name in sorted(files_in(stage)):
        if name in origins:
            if read_binding(stage, name) != read_binding(destination, name):
                raise ValueError(f"conflicting recursive binding {name} from {origins[name]} and {writer}")
            continue
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        (stage / name).rename(target)
        origins[name] = writer


def writer_environment(owner, directory, env):
    variables = {**env, "TS_RS_EXPORT_DIR": str(directory)}
    if variable := OWNER_ENV.get(owner):
        variables[variable] = str(directory)
    return variables


def export_recursive_bindings(owner, executable, filters, directory, env):
    # ts-rs de-duplicates by filename within a process. Two independently derived
    # roots can otherwise publish different shapes under one name, in test order.
    origins = {}
    for test in recursive_tests(executable, filters, env):
        with tempfile.TemporaryDirectory(dir=directory.parent) as scratch:
            stage = Path(scratch)
            isolated = writer_environment(owner, stage, env)
            subprocess.run([executable, "--exact", test], cwd=ROOT, env=isolated, check=True)
            merge_recursive_exports(directory, stage, test, origins)


def export_bindings(temporary, executables):
    stages = {}
    env = {key: value for key, value in os.environ.items()
           if not key.startswith("TS_RS_") and key not in OWNER_ENV.values()}
    for owner, (package, filters) in WRITERS.items():
        directory = temporary / owner
        directory.mkdir()
        print(f"Exporting {owner} bindings", flush=True)
        if owner in RECURSIVE_REFERENCES:
            export_recursive_bindings(owner, executables[package], filters, directory, env)
        else:
            export_env = writer_environment(owner, directory, env)
            subprocess.run([executables[package], "--test-threads", "1", *filters], cwd=ROOT, env=export_env, check=True)
        stages[owner] = directory
    return stages


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="compare Rust output with app/src/gen")
    mode.add_argument("--write", action="store_true", help="replace app/src/gen with assembled Rust output")
    args = parser.parse_args()
    reference = ROOT / "app/src/gen"
    try:
        ownership = binding_owners()
        find_owners(ownership)
        with tempfile.TemporaryDirectory(prefix="culprit-bindings-") as directory:
            bindings = staged_bindings(export_bindings(Path(directory), test_executables()), ownership)
        if args.check:
            compare_bindings(reference, bindings)
        else:
            publish_bindings(reference, bindings)
        print(f"{len(bindings)} generated UI contracts {'match' if args.check else 'written'}")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
