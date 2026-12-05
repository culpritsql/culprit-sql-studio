#!/usr/bin/env python3
"""Assemble the canonical app bindings from their defining export directories."""

import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ROSTER = frozenset({"Engine.ts", "SqlSyntax.ts", "DatabaseProduct.ts", "engines.json",
                    "Plan.ts", "AnyNativePlan.ts", "PlanRule.ts", "PlanFormat.ts"})
PLAN_MODEL = frozenset(name + ".ts" for name in """
    Severity Unit Metric Period UtcInstant SqlIdent PlanRelationKind PlanRelationName
    PlanNodeNames PlanTemporaryTableUse PlanJoinKind PlanBitmapOperation PortablePlan
    ActualSummary ActivityClient Deadlock DeadlockFix DeadlockFixKind DeadlockPattern DeadlockProcess
    DeadlockReport DeadlockResource DefinitionPayload ExecutionProtection ExportFile ExportFormat ExportNote ExportOptions
    Guess InsightArea LockHolder NativeLogIssue NativeLogLimits NativeLogProblem NodeKind NodeRuntime
    PayloadUnavailable PlanAccessRows PlanAutomaticIndex PlanChangedColumn PlanConversion PlanConversionIssue
    PlanCurrentTypeSchemaView PlanExecutionMode PlanFacts PlanIndexColumns PlanIndexHint PlanIndexSpool
    PlanInsight PlanInsightShare PlanInsights PlanKind PlanMeasurementRef PlanMemoryGrantFeedback
    PlanMemoryGrantFeedbackIssue PlanMemoryGrantFeedbackState PlanNode PlanNodeFacts PlanOperatorView
    PlanPageServerIoView PlanParameter PlanParameterComparison PlanParameterContext PlanParameterIssue
    PlanParameterUse PlanParameterUseKind PlanParameterValueState PlanParentRelationship PlanSample PlanSampleSource
    PlanScanCompletion PlanScanThread PlanView PlanWarning RelationalInput RelationalInputKind
    RelationalInputProvenance TriggerTiming WorkerSkew
""".split())
PLANS = frozenset(name + ".ts" for name in """
    ChangeKind CompareContext HypotheticalIndexVerification NodeMatch PlanChange PlanDiff PlanRegion Scenario ScenarioKind
""".split())
NATIVE_PLAN = {
    "mssql": frozenset(name + ".ts" for name in """
        ExtendedEventsBatch ExtendedEventsFormat ImportedEventDeadlock ImportedEventLocation
        MssqlCatalogIndexColumn MssqlCurrentTableType MssqlCurrentTypeColumn MssqlCurrentTypeIndex
        MssqlCurrentTypeModule MssqlCurrentTypeParameter MssqlCurrentTypeSchema MssqlCurrentTypeSchemaStatus
        MssqlExtendedEventKind MssqlExtendedEventObservation MssqlObjectIdentity MssqlPlanFacts
        PlanPageServerIo PlanPageServerIoIssue PlanPageServerMetric
    """.split()),
    "yugabyte": frozenset({"DocdbMetrics.ts", "YugabytePlanFacts.ts"}),
    "clickhouse": frozenset({"ClickHouseOperatorShape.ts", "ClickHousePlanFacts.ts"}),
}
MODEL = PLAN_MODEL | frozenset(name + ".ts" for name in """
    EngineFacts ProductFacts ServerInfo EngineAbilities Ability Capability MissingCapability
    CapabilityAction Platform CloudProvider ConnectionSecurityMode ConnectionSecuritySpec
    SessionAction SessionIdFormat IndexState MaintenanceKind PartitionTail ConstraintValidation
    CleanupEvidence StatisticsFreshness EvidencePresentation Refusal Connect WaitSampling PlanningStep
    WriteLog ReadUnit WriteRows StatementMetrics Fix MeasurementScope WaitScope SignalScope FileKind
    CollectorNote SourceOutcome SourceState StateSourceCoverage ActivityKey BaselinePurpose BaselineReference
    CaptureIdentity CaptureRevision ConfiguredConnectionIdentity DatabaseIdentity DatabaseLocation NativeActivityIdentity
    NativeIdentity NativePlanIdentity NativeQueryIdentity ScanReference SharedResourceIdentity SharedResourceKind
    CheckId ConnectionName FindingId MetricKey SourceId StoreKind Comparison ComparisonReason MeasurementContext
    MeasurementPeriod MeasurementSource ObservationWindow ResetMarker SourceContinuity TelemetryInterval WorkloadKind
    Counter AuthKind Environment ScanRequestSummary PopulationIntent RedactionToken SensitiveValue ComponentVersion
    StatisticsInfo ColumnInfo ForeignKey MissingIndex Setting QueryFamily ConstraintIssue ColumnHistogram
    ConstraintKind RequestEvidence NodeProgress NodeState Timeline TimelineSource QueryTrend Spread
    StatementCost StatementActivity CounterSet CounterScope PlanHistoryKind PeriodStats
    CheckInfo LockedCheck DashboardSignalSlot PortableFinding PortableFindingFacts
    LocalizedText GenericSection SectionHeader SectionProvenance SectionStatus SectionSource SectionReason
    SectionBody SectionCell SectionValue SectionColumn SectionTable SectionEntry JobsSection JobEntryRow JobState
    FileIo FileReference FileScope FileWriteOperation FileIoContext IoAccounting
    ActivityCategory ActivityQuery ActivityReport WaitCategory WaitMechanismSummary WaitQuery WaitsReport
""".split())

PROTOCOL = frozenset(name + ".ts" for name in """
    DeliveryBacklog DeliveryEntry DeliveryPhase QuarantineCounts
    OutboxCaptureState OutboxLimits OutboxRecovery OutboxReplay RecoveredQuarantine SourceWorkState
    protocol/CapturedRead protocol/CollectionDescription protocol/Sample protocol/ObservationFrame protocol/Dataset
    protocol/Selection protocol/CollectionRequest protocol/CollectionRead protocol/SourceCompletion
    CollectionBudget TelemetryStream TelemetrySemantics ConnectionTestKind SourceAdmissionRoute
    CollectionAdmissionRecord CollectionAdmissionStatus SavedAdmissionTarget ScanRecoveryRoute ScanRecoveryStatus
    CurrentRecoveryTarget RecoveryLabel RecoveryTransport
    CapturedRange CollectedFile CollectorConnectionOutcome DefinitionContentKind
    CollectedAnalysisRecord CollectedEvidenceContext CollectedEvidenceMetrics EvidenceGap EvidenceGapReason
    protocol/PublishedDatabaseResourceFields protocol/PublishedResourcesFields PublishedResourceCoverage PublishedResourceCursor PublishedResourceGap
    PublishedResourcePosition PublishedResourceRequest PublishedResourceSelector PublishedResourceTime PublishedResourceWindow
    WarehouseArtifactGap WarehouseArtifactQuery WarehouseArtifactRecord protocol/WarehouseArtifactReportFields WarehouseArtifactScope
    WarehouseArtifactText WarehouseArtifactTextCursor WarehouseArtifactTextRead WarehouseCollectorTarget WarehouseDefinitionArtifact
    WarehouseFleetCursor WarehouseFleetFilter WarehouseFleetFreshness WarehouseFleetGap WarehouseFleetReport WarehouseFleetRequest
    WarehouseFleetRow WarehouseFleetRowTelemetry WarehouseFleetSharedGroup WarehouseFleetSort WarehouseFleetSummary
    WarehouseWindowGap WarehouseWindowQuery protocol/WarehouseWindowReportFields WarehouseWindowView WindowNativeClock WindowOriginal WindowWorkload
    CollectionManifest
    FleetCollectionEvent FleetGap FleetGapPage FleetGapReason FleetSummary FleetWork
    MonitoringEnrollmentSummary MonitoringGap MonitoringGapReason MonitoringScheduleSummary
""".split())


def files_in(directory):
    if not directory.is_dir():
        raise ValueError(f"{directory}: expected a bindings directory")
    files = set()
    for path in directory.rglob("*"):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError(f"{path}: expected an ordinary binding or directory")
        if path.is_file():
            files.add(path.relative_to(directory).as_posix())
    return files


def binding_owners(paths):
    owned = {"roster": ROSTER, "model": MODEL, "protocol": PROTOCOL, "plans": PLANS, **NATIVE_PLAN}
    claimed = set()
    for owner, names in owned.items():
        if duplicate := claimed & names:
            raise ValueError(f"{owner} shares binding ownership: {', '.join(sorted(duplicate))}")
        claimed.update(names)
    if missing := (claimed | {"source-ids.json"}) - paths:
        raise ValueError(f"missing canonical bindings: {', '.join(sorted(missing))}")
    return {**owned, "core": paths - claimed}


def read_binding(directory, name):
    contents = (directory / name).read_bytes()
    if name.startswith("protocol/") and name.endswith(".ts"):
        # ts-rs leaves spaces before multiline field documentation.
        contents = b"\n".join(line.rstrip(b" \t") for line in contents.split(b"\n"))
    return contents


def staged_bindings(reference, stages):
    roots = [reference.resolve(), *(directory.resolve() for directory in stages.values())]
    for index, first in enumerate(roots):
        if any(first.is_relative_to(second) or second.is_relative_to(first) for second in roots[index + 1:]):
            raise ValueError("the reference and all export directories must be disjoint")
    paths = files_in(reference) | ROSTER | MODEL | PROTOCOL | PLANS | set().union(*NATIVE_PLAN.values())
    result = {}
    ownership = binding_owners(paths)
    for owner, required in ownership.items():
        directory = stages[owner]
        available = files_in(directory)
        if missing := required - available:
            raise ValueError(f"{owner}: missing owned bindings: {', '.join(sorted(missing))}")
        # Recursive scratch artifacts never publish over the declared writer.
        references = set()
        if owner == "core":
            references = set().union(*(names for writer, names in ownership.items() if writer != owner))
        elif owner == "protocol":
            references = MODEL
        elif owner in NATIVE_PLAN or owner == "plans":
            references = MODEL | ROSTER
        known_shadows = {name for name in references if name.endswith(".ts")}
        if extra := available - required - known_shadows:
            raise ValueError(f"{owner}: unexpected bindings: {', '.join(sorted(extra))}")
        result.update((name, read_binding(directory, name)) for name in sorted(required))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, default=ROOT / "app/src/gen")
    owners = ("core", "model", "protocol", "plans", "roster", *NATIVE_PLAN)
    for owner in owners:
        parser.add_argument(f"--{owner}", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="compare assembled bindings with the reference")
    mode.add_argument("--stage", type=Path, help="assemble into an empty output directory")
    args = parser.parse_args()
    stages = {owner: getattr(args, owner) for owner in owners}
    try:
        bindings = staged_bindings(args.reference, stages)
        if args.check:
            if drift := [name for name, data in bindings.items()
                         if not (args.reference / name).is_file() or (args.reference / name).read_bytes() != data]:
                raise ValueError(f"binding drift: {', '.join(sorted(drift))}")
        else:
            output = args.stage.resolve()
            for source in (args.reference, *stages.values()):
                source = source.resolve()
                if output.is_relative_to(source) or source.is_relative_to(output):
                    raise ValueError("the output directory must be disjoint from inputs")
            if output.exists() and files_in(output):
                raise ValueError(f"{output}: the assembly directory must be empty")
            for name, data in bindings.items():
                target = output / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
