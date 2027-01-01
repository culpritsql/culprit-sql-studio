use std::{
    cell::Cell,
    task::{Context, Poll, Waker},
};

use culprit_model::{
    EngineId, EngineOwners, Error, ErrorCode, OwnerVisitor, OwnerWalkError, OwnerWalkResult, UtcInstant,
    coverage::{SkippedEntries, StateSourceCoverage, UnreadFiles, UnreadLog},
    identity::{DatabaseIdentity, SharedResourceIdentity},
    time::SourceContinuity,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use ts_rs::TS;

use super::*;

const FIRST: EngineId = EngineId::from_static("fixture-first");
const SECOND: EngineId = EngineId::from_static("fixture-second");

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize, TS, EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = FIRST)]
struct FirstRow {
    rows_read: u32,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize, TS, EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = SECOND)]
struct SecondRow {
    completed: bool,
}

struct First;
struct Second;

impl EngineTypes for First {
    type Row = FirstRow;
    type Scope = ();
    type Target = ();
    type Dataset = String;
}

impl EngineTypes for Second {
    type Row = SecondRow;
    type Scope = bool;
    type Target = u32;
    type Dataset = u32;
}

// If the read aliases can carry the other marker's fields, trait resolution becomes ambiguous.
const _: fn() = || {
    trait RowCheck<Marker> {
        fn check() {}
    }
    impl<T> RowCheck<()> for T {}
    impl<Scope> RowCheck<u8> for CapturedReadFields<SecondRow, Scope> {}
    let _ = <CapturedRead<First> as RowCheck<_>>::check;

    trait SelectionCheck<Marker> {
        fn check() {}
    }
    impl<T> SelectionCheck<()> for T {}
    impl SelectionCheck<u8> for SelectionFields<(), String> {}
    let _ = <Selection<Second> as SelectionCheck<_>>::check;
};

fn instant(value: &str) -> UtcInstant {
    UtcInstant::parse(value).unwrap()
}

fn coverage(source: &str, records: u32) -> StateSourceCoverage {
    serde_json::from_value(json!({
        "source": source, "state": "collected", "records": records, "complete_scope": true,
        "error_code": null, "stopped": null,
    }))
    .unwrap()
}

fn description<Scope>(engine: EngineId, scope: Scope, records: u32) -> CollectionDescriptionFields<Scope> {
    CollectionDescriptionFields {
        target: CollectionTarget::Database(DatabaseIdentity::server(engine, "orders", "db.example.test", 1000, None)),
        partition: SourcePartition::Target,
        source: SourceId::parse("orders-capture").unwrap(),
        observation: ObservationFrame::Snapshot {
            observed_from: instant("2026-01-01T10:00:00Z"),
            observed_until: instant("2026-01-01T10:00:01Z"),
            records,
            sources: vec![coverage("orders read", records)],
        },
        continuity: SourceContinuity::Unverified,
        scope,
    }
}

fn sample<Row>(row: Row) -> Sample<Row> {
    Sample {
        source: SourceId::parse("orders read").unwrap(),
        key: "first-row".into(),
        observed_at: instant("2026-01-01T10:00:01Z"),
        row,
    }
}

#[test]
fn the_two_owner_types_admit_and_decode_their_own_rows() {
    let first: CapturedRead<First> = CapturedReadFields {
        description: description(FIRST, (), 1),
        rows: vec![sample(FirstRow { rows_read: 0 })],
        read_complete: true,
    };
    let second: CapturedRead<Second> = CapturedReadFields {
        description: description(SECOND, true, 1),
        rows: vec![sample(SecondRow { completed: true })],
        read_complete: true,
    };
    assert!(OwnerVisitor::walk(&first, &mut |id| id == &FIRST).is_ok());
    assert!(OwnerVisitor::walk(&second, &mut |id| id == &SECOND).is_ok());

    let encoded = serde_json::to_value(&first).unwrap();
    assert_eq!(encoded["description"]["observation"]["kind"], "snapshot");
    assert_eq!(encoded["rows"][0]["source"], "orders read");
    assert_eq!(serde_json::from_value::<CapturedRead<First>>(encoded).unwrap(), first);
    let encoded = serde_json::to_value(&second).unwrap();
    assert_eq!(encoded["description"]["scope"], true);
    assert_eq!(serde_json::from_value::<CapturedRead<Second>>(encoded).unwrap(), second);
}

#[test]
fn a_foreign_fixed_owner_is_structurally_invalid_even_if_both_ids_are_admitted() {
    let wrong = CapturedReadFields {
        description: description(FIRST, (), 1),
        rows: vec![sample(SecondRow { completed: true })],
        read_complete: true,
    };
    assert_eq!(
        OwnerVisitor::walk(&wrong, &mut |_| panic!("a foreign row must fail before policy")),
        Err(OwnerWalkError::InvalidContext),
    );
    let empty = culprit_model::Roster::new(std::iter::empty(), &[]).unwrap();
    let error = wrong.admit_in(&empty).unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
}

struct VisitedRow<'a>(&'a Cell<u32>);

impl EngineOwners<EngineId> for VisitedRow<'_> {
    fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        self.0.set(self.0.get() + 1);
        visitor.check_context(|id| id == &FIRST)
    }
}

#[test]
fn malformed_frames_are_refused_before_visiting_native_rows_or_admission() {
    let visits = Cell::new(0);
    for failure in ["duplicate-key", "unknown-source", "short-complete", "bad-clock", "observed-after-end", "oversize"]
    {
        let mut read = CapturedReadFields {
            description: description(FIRST, (), 1),
            rows: vec![sample(VisitedRow(&visits))],
            read_complete: true,
        };
        match failure {
            "duplicate-key" => {
                let ObservationFrame::Snapshot { records, sources, .. } = &mut read.description.observation else {
                    unreachable!();
                };
                *records = 2;
                sources[0].records = 2;
                read.rows.push(sample(VisitedRow(&visits)));
            }
            "unknown-source" => read.rows[0].source = SourceId::parse("different-source").unwrap(),
            "short-complete" => read.rows.clear(),
            "bad-clock" => {
                let ObservationFrame::Snapshot { observed_until, .. } = &mut read.description.observation else {
                    unreachable!();
                };
                *observed_until = instant("2026-01-01T09:00:00Z");
            }
            "observed-after-end" => read.rows[0].observed_at = instant("2026-01-01T11:00:00Z"),
            _ => {
                let ObservationFrame::Snapshot { records, .. } = &mut read.description.observation else {
                    unreachable!();
                };
                *records = CollectionBudget::upper_limits().max_snapshot_rows + 1;
            }
        }
        assert_eq!(
            OwnerVisitor::walk(&read, &mut |_| panic!("malformed {failure} must fail before policy")),
            Err(OwnerWalkError::InvalidContext),
        );
        assert_eq!(visits.get(), 0, "{failure}");
    }
    let valid = CapturedReadFields {
        description: description(FIRST, (), 2),
        rows: vec![sample(VisitedRow(&visits))],
        read_complete: false,
    };
    assert!(OwnerVisitor::walk(&valid, &mut |id| id == &FIRST).is_ok());
    assert_eq!(visits.get(), 1);
}

#[test]
fn selections_use_native_tags_and_omit_the_absent_target() {
    let request: CollectionRequest<Second> = CollectionRequestFields {
        subject: CollectionSubject::Database,
        selection: SelectionFields::Snapshot { dataset: DatasetFields::declared(4), target: None },
        budget: CollectionBudget::default(),
    };
    let value = serde_json::to_value(&request).unwrap();
    assert_eq!(value["selection"], json!({ "kind": "snapshot", "dataset": { "native": 4 } }));
    assert!(request.validate().is_ok());

    let history: Selection<First> = SelectionFields::ResourceHistory {
        from: instant("2026-01-02T10:00:00Z"),
        until: instant("2026-01-01T10:00:00Z"),
    };
    assert!(history.validate().is_err());
    let oversized: Selection<Second> = SelectionFields::QueryHistory {
        from: instant("2026-01-01T10:00:00Z"),
        until: instant("2026-01-02T10:00:00.001Z"),
    };
    assert!(oversized.validate().is_err());
}

#[test]
fn configured_connections_only_bind_attempts_and_never_waive_the_budget() {
    let subject = CollectionSubject::ConfiguredConnection {
        connection: culprit_model::identity::ConfiguredConnectionIdentity {
            id: culprit_model::Digest::sha256(b"route"),
            route_revision: culprit_model::Digest::sha256(b"revision"),
            name: "primary".into(),
            engine: FIRST,
        },
    };
    let budget = CollectionBudget::default();
    assert!(RequestBinding::ConnectionAttempt.validate(&subject, &budget).is_ok());
    assert!(RequestBinding::ConnectionAttempt.validate(&CollectionSubject::Database, &budget).is_err());
    let mut request: CollectionRequest<First> = CollectionRequestFields {
        subject,
        selection: SelectionFields::ResourceHistory {
            from: instant("2026-01-01T10:00:00Z"),
            until: instant("2026-01-02T10:00:00Z"),
        },
        budget,
    };
    assert!(request.validate().is_err());
    request.budget.page_rows = 0;
    assert!(RequestBinding::ConnectionAttempt.validate(&request.subject, &request.budget).is_err());
    request.subject = CollectionSubject::Database;
    assert!(request.validate().is_err());
    request.budget = CollectionBudget::default();
    assert!(request.validate().is_ok());
}

#[test]
fn raw_and_typed_windows_share_an_exact_duration_limit() {
    let from = "2026-01-01T11:00:00+01:00";
    for (until, valid) in
        [("2026-01-01T10:00:00Z", false), ("2026-01-02T10:00:00Z", true), ("2026-01-02T10:00:00.000000001Z", false)]
    {
        let selection: Selection<First> =
            SelectionFields::DeadlockHistory { from: instant(from), until: instant(until) };
        assert_eq!(history_bounds(from, until).is_ok(), valid);
        assert_eq!(selection.bounds().is_ok(), valid);
    }
    assert!(history_bounds(from, "2026-01-02T10:00:00.0000000001Z").is_err());
}

#[test]
fn logical_source_names_survive_restarts_without_collapsing_record_identity() {
    use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
    let frame = description(FIRST, (), 1);
    let member = SharedResourceIdentity {
        engine: FIRST,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("cluster"),
        native: NativeIdentity::new("member"),
    };
    let partition =
        |epoch: &str| SourcePartition::InstanceLocal { member: Some(member.clone()), epoch: Some(epoch.into()) };
    let original = partition("first");
    let restarted = partition("second");
    let name = "inventory";
    let logical = original.logical_source_id(&frame.target, name).unwrap();
    assert_eq!(logical, restarted.logical_source_id(&frame.target, name).unwrap());
    assert_ne!(logical, restarted.logical_source_id(&frame.target, "another-read").unwrap());
    assert_ne!(logical, SourcePartition::Target.logical_source_id(&frame.target, name).unwrap());
    assert_ne!(
        original.scoped_id("records", &frame.target, name, &()).unwrap(),
        restarted.scoped_id("records", &frame.target, name, &()).unwrap()
    );
    assert!(original.logical_source_id(&description(SECOND, (), 1).target, name).is_err());
}

#[test]
fn page_shape_enforces_the_requested_count_and_cursor_limit() {
    let limits = CollectionBudget { page_rows: 1, ..CollectionBudget::default() };
    let mut page = CollectionReadFields::Page { records: vec![1], next_cursor: Some("cursor".into()) };
    let page: &mut CollectionReadFields<u32, String> = &mut page;
    assert!(page.validate(&limits).is_ok());
    let CollectionReadFields::Page { next_cursor, .. } = page else { unreachable!() };
    *next_cursor = Some("x".repeat(MAX_CURSOR_BYTES + 1));
    assert!(page.validate(&limits).is_err());
    let page: CollectionReadFields<u32, String> = CollectionReadFields::Page { records: vec![1, 2], next_cursor: None };
    assert!(page.validate(&limits).is_err());
}

struct Session(SourceShutdown);

#[async_trait::async_trait]
impl SettledSession for Session {
    async fn settle_session(&mut self) -> SourceShutdown {
        self.0
    }
}

#[test]
fn unconfirmed_settlement_overrides_provisional_success_and_failure() {
    use std::future::Future;
    assert_eq!(Session(SourceShutdown::Quiescent).generation(), None);
    assert_eq!(confirm_shutdown(SourceShutdown::Quiescent, Ok(42)).unwrap(), 42);
    for provisional in [Ok(42), Err(Error::invalid("fixture failure"))] {
        let mut future = std::pin::pin!(Session(SourceShutdown::Unconfirmed).finish(provisional));
        let Poll::Ready(result) = future.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
            panic!("the fixture never waits");
        };
        assert_eq!(CollectionStop::from_error(&result.unwrap_err()), CollectionStop::CancellationUnconfirmed);
    }
}

#[test]
fn an_unconfirmed_settlement_keeps_the_diagnostic_of_the_first_failure() {
    use culprit_model::error::DatabaseFailure;
    let cause = Error::database(ErrorCode::ConnectionFailed, DatabaseFailure::Unavailable, None);
    let error = confirm_shutdown::<()>(SourceShutdown::Unconfirmed, Err(cause.clone())).unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    assert_eq!(error.diagnostic(), cause.diagnostic());
}

#[ts_rs::writer]
#[test]
fn export_protocol_declarations() {
    let Some(directory) = std::env::var_os("CULPRIT_PROTOCOL_EXPORT_DIR") else { return };
    let config = ts_rs::Config::from_env().with_out_dir(directory);
    crate::capture_history::RecordedRead::<()>::export(&config).unwrap();
    crate::captured_snapshot::CapturedSnapshotRead::<(), ()>::export(&config).unwrap();
    crate::captured_snapshot::history::CapturedQueryHistoryRead::<(), ()>::export(&config).unwrap();
    crate::captured_snapshot::history::CapturedQueryHistoryRow::<()>::export(&config).unwrap();
    crate::captured_snapshot::history::QueryHistoryFragment::<()>::export(&config).unwrap();
    crate::captured_snapshot::CapturedReadRef::export(&config).unwrap();
    crate::captured_snapshot::CapturedStreamRows::export(&config).unwrap();
    crate::captured_snapshot::CapturedPosition::export(&config).unwrap();
    crate::captured_snapshot::CapturedRecordReference::export(&config).unwrap();
    crate::captured_snapshot::CapturedSnapshotOrigin::export(&config).unwrap();
    crate::captured_snapshot::CapturedSnapshotPosition::export(&config).unwrap();
    crate::read_metrics::ReadLoads::export(&config).unwrap();
    crate::read_metrics::ReadWorkMetrics::<()>::export(&config).unwrap();
    crate::read_metrics::ReadWorkSummary::<()>::export(&config).unwrap();
    crate::source_overhead::SourceAcquisitionSeal::export(&config).unwrap();
    crate::source_overhead::CapturedSourceAcquisition::<()>::export(&config).unwrap();
    crate::source_overhead::SourceOverheadCaptureSummary::<()>::export(&config).unwrap();
    crate::source_overhead::SourceOverheadReport::<()>::export(&config).unwrap();
    crate::source_overhead::CollectedSourceOverheadAnalysis::<()>::export(&config).unwrap();
    crate::source_overhead::HistoricalSourceOverhead::<()>::export(&config).unwrap();
    StatementCounterSample::export(&config).unwrap();
    StatementCounterSnapshot::<()>::export(&config).unwrap();
    StatementDistribution::export(&config).unwrap();
    RecipePurpose::export(&config).unwrap();
    RecipeQualificationGap::export(&config).unwrap();
    ActivityBlockingStatus::export(&config).unwrap();
    crate::activity::CountedWaiters::export(&config).unwrap();
    crate::activity::QueryMemory::export(&config).unwrap();
    crate::activity::MemoryQueue::export(&config).unwrap();
    crate::blocking::LiveShortage::export(&config).unwrap();
    crate::activity::UnnamedWaiters::export(&config).unwrap();
    ActivityCondition::export(&config).unwrap();
    ActivityDetailStatus::export(&config).unwrap();
    crate::activity::AnswerPart::export(&config).unwrap();
    crate::activity::MissingPart::export(&config).unwrap();
    crate::activity::MissingReason::export(&config).unwrap();
    ActivityPopulation::export(&config).unwrap();
    ActivityProgress::export(&config).unwrap();
    crate::secondary_recovery::RecoveryReaderEvidence::export(&config).unwrap();
    crate::secondary_recovery::SecondaryRecoveryPoint::<(), ()>::export(&config).unwrap();
    crate::secondary_recovery::ReadableSecondaryRecoveryReport::<()>::export(&config).unwrap();
    crate::secondary_recovery::RecoveryReaderRole::export(&config).unwrap();
    crate::secondary_recovery::SecondaryReader::<()>::export(&config).unwrap();
    crate::maintenance::MaintenanceClassification::export(&config).unwrap();
    crate::maintenance::MaintenanceClassificationIssue::export(&config).unwrap();
    crate::maintenance::MaintenanceDirection::export(&config).unwrap();
    crate::maintenance::MaintenanceParticipation::export(&config).unwrap();
    crate::maintenance::MaintenanceReference::export(&config).unwrap();
    crate::maintenance::MaintenanceRelationIssue::export(&config).unwrap();
    crate::maintenance::MaintenanceReport::export(&config).unwrap();
    ActivitySnapshotDescription::export(&config).unwrap();
    crate::StatementCounterBlock::export_with_parts(&config);
    crate::ShownStatements::export(&config).unwrap();
    crate::StatementPopulation::export(&config).unwrap();
    crate::StatementsSince::export(&config).unwrap();
    crate::UnlistedStatements::export(&config).unwrap();
    ActivityWaitClass::export(&config).unwrap();
    ActivityWaitOwner::export(&config).unwrap();
    BlockingObservation::export(&config).unwrap();
    TransactionWaitOwner::export(&config).unwrap();
    UnknownWaitOwner::export(&config).unwrap();
    activity::LockWait::<()>::export(&config).unwrap();
    activity::RunKey::export(&config).unwrap();
    activity::NativeBlockingOwnerContext::export(&config).unwrap();
    activity::NativeRelationLockEdge::export(&config).unwrap();
    activity::AskedChain::export(&config).unwrap();
    activity::AskedWait::export(&config).unwrap();
    activity::ChainMember::export(&config).unwrap();
    activity::EndedRequest::export(&config).unwrap();
    activity::WorkKind::export(&config).unwrap();
    activity::WorkName::export(&config).unwrap();
    activity::ChainAnswer::export(&config).unwrap();
    activity::HeldLock::export(&config).unwrap();
    activity::HeldLockMode::export(&config).unwrap();
    activity::ChainAnswers::export(&config).unwrap();
    activity::LockTaker::export(&config).unwrap();
    activity::LockedObject::export(&config).unwrap();
    activity::ActivitySessionContext::<()>::export(&config).unwrap();
    RetainedActualPlanRequest::export(&config).unwrap();
    settings::SettingObservation::export(&config).unwrap();
    settings::SettingNature::export(&config).unwrap();
    settings::SettingDefaultSource::export(&config).unwrap();
    activity::ActivityPoint::<(), ()>::export(&config).unwrap();
    activity::ActivityRequestFocus::<()>::export(&config).unwrap();
    activity::ActivityWaitFocus::<()>::export(&config).unwrap();
    collection_selection::CollectionSelection::<(), (), (), (), ()>::export(&config).unwrap();
    collection_selection::SnapshotInput::<(), ()>::export(&config).unwrap();
    scheduler::SchedulerSnapshot::<(), ()>::export(&config).unwrap();
    activity::SnapshotSelectionFocus::<()>::export(&config).unwrap();
    activity::ActivityBlockingFocusResult::<()>::export(&config).unwrap();
    request_work::FocusedRequestResult::<()>::export(&config).unwrap();
    activity::ActivityWait::<()>::export(&config).unwrap();
    activity::ActivityCounters::export(&config).unwrap();
    activity::PreviousRequest::export(&config).unwrap();
    activity::RequestResourceCounters::export(&config).unwrap();
    activity::SessionProgressContext::export(&config).unwrap();
    LocalResourceReadScope::export(&config).unwrap();
    crate::source_read::WithoutStart::export(&config).unwrap();
    SharedResourceReadScope::export(&config).unwrap();
    activity::BlockingClosureDescription::export(&config).unwrap();
    activity::BlockingClosureStatus::export(&config).unwrap();
    ReadConnectionAttempt::export(&config).unwrap();
    ReadConnectionOutcome::export(&config).unwrap();
    ReadConnectionPhase::export(&config).unwrap();
    ReadConnectionStage::export(&config).unwrap();
    ReadConnectionUse::export(&config).unwrap();
    ReadConnectionWork::export(&config).unwrap();
    ReadQueryMetrics::export(&config).unwrap();
    ReadStopCount::export(&config).unwrap();
    StatementTiming::export(&config).unwrap();
    connection::ConnectionSpec::export(&config).unwrap();
    connection::SshConfig::export(&config).unwrap();
    connection::ConnectionSecurity::export(&config).unwrap();
    connection::ConnectionSecurityInfo::export(&config).unwrap();
    WarehouseAzureProfile::export(&config).unwrap();
    WarehouseAwsProfile::export(&config).unwrap();
    WarehouseEndpoint::export(&config).unwrap();
    WarehouseRecovery::export(&config).unwrap();
    WarehouseConnectionSettings::export(&config).unwrap();
    WarehouseConnectionRef::export(&config).unwrap();
    WarehouseConnectionInfo::export(&config).unwrap();
    SaveWarehouseConnection::export(&config).unwrap();
    WarehouseAnalysisLimitations::export(&config).unwrap();
    WarehouseIncidentView::<()>::export(&config).unwrap();
    WindowReplicationPoint::export(&config).unwrap();
    WindowMemoryGrantKind::export(&config).unwrap();
    WindowMemoryGrantPoint::export(&config).unwrap();
    WindowJobsPoint::export(&config).unwrap();
    RecipeQualificationState::export(&config).unwrap();
    RecipeQualificationSummary::<()>::export(&config).unwrap();
    crate::Session::export(&config).unwrap();
    SessionActionOutcome::export(&config).unwrap();
    SessionActionRoute::export(&config).unwrap();
    SessionActionRequest::export(&config).unwrap();
    SessionActionTarget::export(&config).unwrap();
    SessionResourceUsage::export(&config).unwrap();
    SessionStatementContext::export(&config).unwrap();
    CapturedReadFields::<(), ()>::export(&config).unwrap();
    CollectionDescriptionFields::<()>::export(&config).unwrap();
    Sample::<()>::export(&config).unwrap();
    ObservationFrame::export(&config).unwrap();
    DiagnosticInputIneligibility::export(&config).unwrap();
    DiagnosticInputQualification::<()>::export(&config).unwrap();
    reports::retained_failure_report::RetainedFailureReport::<()>::export(&config).unwrap();
    DiagnosticLifecycle::export(&config).unwrap();
    query_progress::StatementEstimate::export(&config).unwrap();
    query_progress::QueryProgress::<(), (), ()>::export(&config).unwrap();
    DiagnosticRecoveryProof::export(&config).unwrap();
    crate::diagnostic_scope::DiagnosticScope::<()>::export(&config).unwrap();
    crate::diagnostic_scope::DiagnosticPopulation::<()>::export(&config).unwrap();
    DiagnosisRefusal::export(&config).unwrap();
    DiagnosticAnalysisStatus::export(&config).unwrap();
    DiagnosticCaptureDescription::<()>::export(&config).unwrap();
    source_read::SourceReadExecutionScope::export(&config).unwrap();
    source_read::SourceReadStageState::<()>::export(&config).unwrap();
    source_read::SourceReadStage::<(), ()>::export(&config).unwrap();
    source_read::SourceReadStages::<(), ()>::export(&config).unwrap();
    EpisodeRevision::export(&config).unwrap();
    diagnostic_revision::Recurrence::export(&config).unwrap();
    diagnostic_revision::StatementRecurrence::export(&config).unwrap();
    diagnostic_revision::StatementPause::export(&config).unwrap();
    diagnostic_revision::Moment::export(&config).unwrap();
    diagnostic_revision::TroubleOf::export(&config).unwrap();
    diagnostic_revision::Moments::export(&config).unwrap();
    diagnostic_revision::EarlierMoments::export(&config).unwrap();
    diagnostic_revision::CountedAround::export(&config).unwrap();
    diagnostic_revision::NotFollowed::export(&config).unwrap();
    diagnostic_revision::UnseenEnd::export(&config).unwrap();
    diagnostic_revision::ReadLacks::export(&config).unwrap();
    diagnostic_revision::Told::export(&config).unwrap();
    crate::archive_metrics::ArchiveRootRead::export(&config).unwrap();
    crate::archive_metrics::DamagedRows::export(&config).unwrap();
    diagnostic_revision::EarlierIncident::export(&config).unwrap();
    diagnostic_revision::HiddenRun::export(&config).unwrap();
    diagnostic_revision::RunGap::export(&config).unwrap();
    diagnostic_revision::AnsweredPart::export(&config).unwrap();
    diagnostic_revision::AnsweredSession::export(&config).unwrap();
    diagnostic_revision::KeptAnswer::export(&config).unwrap();
    diagnostic_revision::EndedStatement::export(&config).unwrap();
    diagnostic_revision::Recorded::export(&config).unwrap();
    diagnostic_revision::FailedWork::export(&config).unwrap();
    diagnostic_revision::Seldom::export(&config).unwrap();
    collector_fleet::DiagnosticAttemptReceipt::export(&config).unwrap();
    collector_fleet::DiagnosticAnalysisIssue::export(&config).unwrap();
    collector_fleet::MissingIdentity::export(&config).unwrap();
    diagnostic_revision::DiagnosticInvestigationOutcome::export(&config).unwrap();
    diagnostic_revision::DiagnosticInvestigationEvent::<()>::export(&config).unwrap();
    diagnostic_revision::EpisodeHistory::<(), (), (), ()>::export(&config).unwrap();
    diagnostic_revision::DiagnosticRevision::<(), ()>::export(&config).unwrap();
    diagnostic_revision::DiagnosticReport::<(), ()>::export(&config).unwrap();
    DiagnosticCheckpoint::<()>::export(&config).unwrap();
    DiagnosticCheckpointPart::<()>::export(&config).unwrap();
    source_observation::SourceObservation::<(), (), (), (), (), ()>::export(&config).unwrap();
    SampleHistoryHeader::export(&config).unwrap();
    ActivityCaptureHeader::<()>::export(&config).unwrap();
    PagedCaptureHeader::<()>::export(&config).unwrap();
    SnapshotCaptureHeader::<(), ()>::export(&config).unwrap();
    SourceReadHeader::export(&config).unwrap();
    PagedSnapshotDescription::<()>::export(&config).unwrap();
    StateSnapshotDescription::<()>::export(&config).unwrap();
    TelemetryCollection::<()>::export(&config).unwrap();
    query_definitions::QueryDefinition::export(&config).unwrap();
    query_definitions::PlanDefinition::export(&config).unwrap();
    query_definitions::NativeRetainedPlan::export(&config).unwrap();
    query_definitions::ObjectDefinitionRecord::<()>::export(&config).unwrap();
    QueryHistoryDescription::export(&config).unwrap();
    QueryIdGeneration::export(&config).unwrap();
    IntervalRecording::export(&config).unwrap();
    PartlyRecorded::export(&config).unwrap();
    crate::RestOfPopulation::export(&config).unwrap();
    QueryHistoryPopulationBinding::export(&config).unwrap();
    QueryHistoryPopulationBindingEntry::export(&config).unwrap();
    crate::QueryIdGeneration::export(&config).unwrap();
    crate::IntervalRecording::export(&config).unwrap();
    crate::PartlyRecorded::export(&config).unwrap();
    SampleHistoryDescription::export(&config).unwrap();
    crate::runtime_population::NativeRuntimePopulation::export(&config).unwrap();
    crate::runtime_population::NativeRuntimePopulationCatalog::export(&config).unwrap();
    crate::wait_semantics::NativeWaitMeaning::export(&config).unwrap();
    crate::wait_semantics::QueryWaitSemantics::export(&config).unwrap();
    crate::wait_semantics::WaitCaptureCoverage::export(&config).unwrap();
    crate::wait_semantics::WaitCaptureState::export(&config).unwrap();
    crate::wait_semantics::WaitDisposition::export(&config).unwrap();
    DatasetFields::<()>::export(&config).unwrap();
    DeclaredDataset::<()>::export(&config).unwrap();
    SelectionFields::<(), ()>::export(&config).unwrap();
    CollectionRequestFields::<()>::export(&config).unwrap();
    CollectionReadFields::<(), ()>::export(&config).unwrap();
    SourceCompletionFields::<(), (), ()>::export(&config).unwrap();
    CollectionBudget::export(&config).unwrap();
    crate::DeadlockEvent::export(&config).unwrap();
    crate::EventHistoryDescription::export(&config).unwrap();
    crate::ExportedRecord::<()>::export(&config).unwrap();
    TelemetryStream::export(&config).unwrap();
    TelemetrySemantics::export(&config).unwrap();
    ConnectionTestKind::export(&config).unwrap();
    SourceAdmissionRoute::export(&config).unwrap();
    CollectionAdmissionRecord::export(&config).unwrap();
    CollectionAdmissionStatus::export(&config).unwrap();
    ScanRecoveryRoute::export(&config).unwrap();
    ScanRecoveryStatus::export(&config).unwrap();
    SavedAdmissionTarget::export(&config).unwrap();
    CurrentRecoveryTarget::export(&config).unwrap();
    RecoveryLabel::export(&config).unwrap();
    RecoveryTransport::export(&config).unwrap();
    DeliveryBacklog::export(&config).unwrap();
    DeliveryEntry::export(&config).unwrap();
    DeliveryPhase::export(&config).unwrap();
    DeliveryTimes::export(&config).unwrap();
    QuarantineCounts::export(&config).unwrap();
    OutboxCaptureState::export(&config).unwrap();
    CollectionTarget::export(&config).unwrap();
    CollectionSubject::export(&config).unwrap();
    SourcePartition::export(&config).unwrap();
    NativeReadContext::export(&config).unwrap();
    ObservationReadContext::export(&config).unwrap();
    OutboxLimits::export(&config).unwrap();
    OutboxRecovery::export(&config).unwrap();
    OutboxReplay::export(&config).unwrap();
    QuarantinedCapture::export(&config).unwrap();
    SourceWorkState::export(&config).unwrap();
    CapturedRange::export(&config).unwrap();
    CollectedFile::export(&config).unwrap();
    CollectorConnectionOutcome::export(&config).unwrap();
    DefinitionContentKind::export(&config).unwrap();
    CollectedAnalysisRecord::<()>::export(&config).unwrap();
    collected_analysis::CollectedResourceAnalysis::<(), (), ()>::export(&config).unwrap();
    collected_analysis::CollectedQueryAnalysis::<(), (), (), ()>::export(&config).unwrap();
    collected_analysis::CollectedQueryAnalysisResult::<(), ()>::export(&config).unwrap();
    CollectedEvidenceContext::<(), ()>::export(&config).unwrap();
    CollectedEvidenceMetrics::export(&config).unwrap();
    CollectedWindowInput::export(&config).unwrap();
    collected_window::CollectedWindowComparison::<()>::export(&config).unwrap();
    collected_window::CollectedWindowSection::<(), (), ()>::export(&config).unwrap();
    collected_window::CollectedQueryWindowAnalysis::<(), (), ()>::export(&config).unwrap();
    CollectedWindowGap::export(&config).unwrap();
    CollectedWindowSupersession::export(&config).unwrap();
    CollectedComparisonGap::export(&config).unwrap();

    EvidenceGap::export(&config).unwrap();
    EvidenceGapReason::export(&config).unwrap();
    PublishedResourceCoverage::export(&config).unwrap();
    PublishedResourceCursor::export(&config).unwrap();
    PublishedResourceGap::export(&config).unwrap();
    PublishedResourcePosition::export(&config).unwrap();
    PublishedResourceRequest::export(&config).unwrap();
    PublishedResourceSelector::export(&config).unwrap();
    PublishedResourceTime::export(&config).unwrap();
    PublishedResourceWindow::export(&config).unwrap();
    WarehouseArtifactGap::export(&config).unwrap();
    WarehouseArtifactQuery::export(&config).unwrap();
    WarehouseArtifactScope::export(&config).unwrap();
    WarehouseArtifactText::export(&config).unwrap();
    WarehouseArtifactTextCursor::export(&config).unwrap();
    WarehouseArtifactTextRead::export(&config).unwrap();
    WarehouseCollectorTarget::export(&config).unwrap();
    WarehouseFleetCursor::export(&config).unwrap();
    WarehouseFleetFilter::export(&config).unwrap();
    WarehouseFleetFreshness::export(&config).unwrap();
    WarehouseFleetGap::export(&config).unwrap();
    WarehouseFleetReport::export(&config).unwrap();
    WarehouseFleetRequest::export(&config).unwrap();
    WarehouseFleetRow::export(&config).unwrap();
    WarehouseFleetRowTelemetry::export(&config).unwrap();
    WarehouseFleetSharedGroup::export(&config).unwrap();
    WarehouseFleetSort::export(&config).unwrap();
    WarehouseFleetSummary::export(&config).unwrap();
    WarehouseWindowComparison::export(&config).unwrap();
    WarehouseWindowComparisonQuery::export(&config).unwrap();
    WarehouseWindowGap::export(&config).unwrap();
    LeftOutEntries::export(&config).unwrap();
    UnreadCase::export(&config).unwrap();
    UnreadReason::export(&config).unwrap();
    WarehouseWindowQuery::export(&config).unwrap();
    WarehouseWindowView::export(&config).unwrap();
    WindowNativeClock::export(&config).unwrap();
    WindowPopulationComparison::export(&config).unwrap();
    connection_control::AttemptPurpose::export(&config).unwrap();
    connection_control::CollectorCaptureOutcome::export(&config).unwrap();
    connection_control::CollectorConnectionDescription::export(&config).unwrap();
    connection_control::CollectorConnectionNativeLink::export(&config).unwrap();
    connection_control::CollectorConnectionObservation::export(&config).unwrap();
    connection_control::CollectorConnectionOriginalEvidence::export(&config).unwrap();
    recipes::RecipeSubject::export(&config).unwrap();
    recipes::ReadUse::export(&config).unwrap();
    recipes::BuiltinRecipeSafety::<()>::export(&config).unwrap();
    recipes::RecipeAdmission::<(), (), ()>::export(&config).unwrap();
    recipes::RecipeCostReceipt::<(), (), ()>::export(&config).unwrap();
    recipes::RecipeCostScope::<()>::export(&config).unwrap();
    recipes::RecipeDescriptor::<(), (), ()>::export(&config).unwrap();
    recipes::RecipeExecutionAdmission::<(), (), ()>::export(&config).unwrap();
    WindowActivityPoint::<()>::export(&config).unwrap();
    WindowEngineReport::<()>::export(&config).unwrap();
    WindowWaitDelta::export(&config).unwrap();
    WindowWaitInterval::export(&config).unwrap();
    DiagnosticAncestryRole::export(&config).unwrap();
    crate::IncidentAnalysisContext::<()>::export(&config).unwrap();
    crate::IncidentDatabaseSelector::export(&config).unwrap();
    crate::IncidentEvidenceAvailability::export(&config).unwrap();
    crate::IncidentEvidenceRelationship::<(), ()>::export(&config).unwrap();
    crate::IncidentReadGap::export(&config).unwrap();
    crate::IncidentReadReport::<(), (), (), (), ()>::export(&config).unwrap();
    WindowOriginalTime::export(&config).unwrap();
    WindowRowTime::export(&config).unwrap();
    WindowRowPlacement::export(&config).unwrap();
    WindowPublishedRules::export(&config).unwrap();
    CollectionManifest::<(), (), (), ()>::export(&config).unwrap();
    PublishedDatabaseResource::<()>::export(&config).unwrap();
    PublishedResources::<()>::export(&config).unwrap();
    WarehouseArtifactRecord::<()>::export(&config).unwrap();
    WarehouseArtifactReport::<()>::export(&config).unwrap();
    WarehouseDefinitionArtifact::<()>::export(&config).unwrap();
    WarehouseWindowReport::<(), (), (), (), (), ()>::export(&config).unwrap();
    WindowOriginal::<()>::export(&config).unwrap();
    WindowWorkload::<()>::export(&config).unwrap();
    FleetCollectionEvent::export(&config).unwrap();
    FleetGap::export(&config).unwrap();
    FleetGapPage::export(&config).unwrap();
    FleetGapReason::export(&config).unwrap();
    FleetSummary::export(&config).unwrap();
    FleetWork::export(&config).unwrap();
    RefusedFollowup::export(&config).unwrap();
    WorkTimes::export(&config).unwrap();
    PoolRest::export(&config).unwrap();
    RestReason::export(&config).unwrap();
    UntrackedSessions::export(&config).unwrap();
    MonitoringEnrollmentSummary::export(&config).unwrap();
    MonitoringGap::export(&config).unwrap();
    MonitoringGapReason::export(&config).unwrap();
    MonitoringScheduleSummary::export(&config).unwrap();
    use crate::collector_fleet::{
        ActivityPolicy, FleetInventory, FleetSchedule, FleetTarget, IntervalDiscoveryPage, IntervalDiscoveryRequest,
        MonitoringPolicy, ScheduledCollection,
    };
    monitor::ActivityMonitorEvent::export(&config).unwrap();
    monitor::ActivityMonitorOptions::export(&config).unwrap();
    monitor::ActivityMonitorSummary::export(&config).unwrap();
    reports::incident_history_report::IncidentHistoryEntry::export(&config).unwrap();
    reports::incident_history_report::IncidentHistoryEvidence::export(&config).unwrap();
    reports::incident_history_report::IncidentHistoryProvenance::export(&config).unwrap();
    reports::incident_history_report::IncidentHistoryReport::export(&config).unwrap();
    reports::wait_counter_report::WaitCounterEntry::export(&config).unwrap();
    reports::wait_counter_report::WaitCounterIssue::export(&config).unwrap();
    reports::wait_counter_report::WaitCounterReport::export(&config).unwrap();
    wait_semantics::WaitCounterObservation::export(&config).unwrap();
    wait_semantics::snapshot::WaitCounterSnapshot::<()>::export(&config).unwrap();
    ActivityPolicy::export(&config).unwrap();
    FleetInventory::<()>::export(&config).unwrap();
    FleetSchedule::<()>::export(&config).unwrap();
    FleetTarget::<()>::export(&config).unwrap();
    IntervalDiscoveryPage::export(&config).unwrap();
    IntervalDiscoveryRequest::export(&config).unwrap();
    MonitoringPolicy::export(&config).unwrap();
    ScheduledCollection::<()>::export(&config).unwrap();
    provider_observation::ProviderReadCoverage::export(&config).unwrap();
    provider_observation::ProviderReadDisposition::export(&config).unwrap();
    provider_observation::ProviderReaderSummary::<()>::export(&config).unwrap();
    provider_observation::ProviderAcquisitionSummary::<()>::export(&config).unwrap();
    provider_observation::ProviderAcquisitionReport::<()>::export(&config).unwrap();
    provider_observation::ObservedProbeAttempt::<()>::export(&config).unwrap();
    provider_observation::ObservedScanAttempt::<(), ()>::export(&config).unwrap();
    provider_observation::ProviderReadKind::export(&config).unwrap();
    provider_observation::ProviderReaderDisposition::export(&config).unwrap();
    provider_observation::ProviderFactoryOutcome::export(&config).unwrap();
    provider_observation::ProviderFactorySpan::export(&config).unwrap();
    provider_observation::ProviderReadFailure::export(&config).unwrap();
    provider_observation::ProviderReadGap::export(&config).unwrap();
    provider_observation::ProviderSetupAccounting::export(&config).unwrap();
    reports::commit_pipeline::CommitPipelineContextBinding::export(&config).unwrap();
    reports::commit_pipeline::CommitPipelineCounter::export(&config).unwrap();
    reports::commit_pipeline::CommitPipelineCounterKind::export(&config).unwrap();
    reports::commit_pipeline::CommitPipelineCoverage::export(&config).unwrap();
    reports::commit_pipeline::CommitPipelineIncrease::export(&config).unwrap();
    reports::commit_pipeline::CommitPipelineInterval::export(&config).unwrap();
    reports::commit_pipeline::CommitPipelineIntervalGap::export(&config).unwrap();
    reports::commit_pipeline::CommitPipelineIntervalIssue::export(&config).unwrap();
    reports::commit_pipeline::CommitPipelineIntervalMechanism::export(&config).unwrap();
    reports::commit_pipeline::CommitPipelineIntervalScope::export(&config).unwrap();
    reports::commit_pipeline::CommitPipelineIntervalValue::export(&config).unwrap();
    reports::commit_pipeline::CommitPipelineOriginal::export(&config).unwrap();
    reports::commit_pipeline::CommitPipelineProducerActor::export(&config).unwrap();
    reports::commit_pipeline::CommitPipelineReport::<()>::export(&config).unwrap();
    reports::commit_pipeline::CommitPipelineStage::export(&config).unwrap();
    reports::connection_outcome_report::ConnectionOutcomeReference::export(&config).unwrap();
    reports::connection_outcome_report::ConnectionOutcomeMetric::export(&config).unwrap();
    reports::connection_outcome_report::ConnectionOutcomeEntry::export(&config).unwrap();
    reports::connection_outcome_report::ConnectionOutcomeReport::export(&config).unwrap();
    reports::cached_plans::CachedPlanReport::<(), ()>::export(&config).unwrap();
    reports::cached_plans::CachedPlanEntry::<(), ()>::export(&config).unwrap();
    reports::cached_plans::CachedPlanLimit::export(&config).unwrap();
    reports::cached_plans::CachedPlanLimitation::export(&config).unwrap();
    reports::cached_plans::CachedPlanPayload::export(&config).unwrap();
    reports::current_request_work_report::CurrentRequestWorkEntry::export(&config).unwrap();
    reports::current_request_work_report::CurrentRequestWorkReport::export(&config).unwrap();
    maintenance_progress::MaintenanceProgressSnapshot::<(), ()>::export(&config).unwrap();
    reports::maintenance_progress_report::MaintenanceProgressEntry::<(), ()>::export(&config).unwrap();
    reports::maintenance_progress_report::MaintenanceProgressReport::<(), ()>::export(&config).unwrap();
    reports::replication_report::ReplicationReport::export(&config).unwrap();
    replication_pressure::ReplicationPressurePoint::export(&config).unwrap();
    replication_pressure::ReplicationPressureTrigger::<()>::export(&config).unwrap();
    reports::session_census_report::SessionCensusField::export(&config).unwrap();
    reports::session_census_report::SessionCensusEntry::export(&config).unwrap();
    reports::session_census_report::SessionCensusReport::export(&config).unwrap();
    reports::statement_work_report::StatementWorkReport::<()>::export(&config).unwrap();
    reports::statement_work_report::StatementWorkEntry::<()>::export(&config).unwrap();
    reports::statement_work_report::TemporaryWorkExplanation::export(&config).unwrap();
    reports::session_census_report::SessionClientGroupKey::export(&config).unwrap();
    reports::session_census_report::SessionCensusClientGroup::export(&config).unwrap();
    reports::session_census_report::SessionCensusClientGroups::export(&config).unwrap();
    reports::session_census_report::SessionClientDatabase::export(&config).unwrap();
    reports::session_census_report::RecentClientPopulationCoverage::export(&config).unwrap();
    reports::session_census_report::SessionCensusRecentClients::export(&config).unwrap();
    activity::CountedSessions::export(&config).unwrap();
    derived_diagnosis::DerivedAnswerKind::export(&config).unwrap();
    derived_diagnosis::ListedMember::export(&config).unwrap();
    derived_diagnosis::ListedRing::export(&config).unwrap();
    derived_diagnosis::ListedStatements::export(&config).unwrap();
    derived_diagnosis::RankedStatement::export(&config).unwrap();
    derived_diagnosis::RankedAnswer::export(&config).unwrap();
    derived_diagnosis::RankedAnswers::export(&config).unwrap();
    crate::custody::EvidenceOrigin::export(&config).unwrap();
    crate::outbox::FailedPiece::export(&config).unwrap();
    crate::outbox::FailedStage::export(&config).unwrap();
    crate::outbox::MissingRead::export(&config).unwrap();
    crate::outbox::RestingPool::export(&config).unwrap();
    crate::outbox::UnreadCause::export(&config).unwrap();
    crate::outbox::UnreadDatabase::export(&config).unwrap();
    crate::incident_read::IncidentInterpretation::export(&config).unwrap();
    crate::incident_read::OtherInterpretation::export(&config).unwrap();
    derived_diagnosis::DerivedInputReference::export(&config).unwrap();
    derived_diagnosis::DerivedDiagnosisDescription::export(&config).unwrap();
    derived_diagnosis::DerivedDiagnosis::<(), ()>::export(&config).unwrap();
    derived_diagnosis::DerivedFindingAssessment::export(&config).unwrap();
    derived_diagnosis::DerivedFindingEvaluations::export(&config).unwrap();
    derived_diagnosis::DerivedFindingScope::export(&config).unwrap();
    derived_diagnosis::DerivedLeftOut::export(&config).unwrap();
    crate::saved_catalog::CatalogFamily::export(&config).unwrap();
    derived_diagnosis::DerivedChangeEvaluation::export(&config).unwrap();
    derived_diagnosis::DerivedChange::<()>::export(&config).unwrap();
    derived_diagnosis::DerivedFinding::<()>::export(&config).unwrap();
    derived_diagnosis::DerivedIncident::export(&config).unwrap();
    derived_diagnosis::DerivedCase::export(&config).unwrap();
    derived_diagnosis::DerivedClaim::export(&config).unwrap();
    derived_diagnosis::DerivedConfidence::export(&config).unwrap();
    derived_diagnosis::DerivedImpact::export(&config).unwrap();
    derived_diagnosis::DerivedMachines::export(&config).unwrap();
    derived_diagnosis::DerivedWaiting::export(&config).unwrap();
    derived_diagnosis::DerivedEarlierAnswer::export(&config).unwrap();
    derived_diagnosis::participants::DerivedParticipants::export(&config).unwrap();
    derived_diagnosis::participants::DerivedHolding::export(&config).unwrap();
    derived_diagnosis::participants::DerivedInnerLock::export(&config).unwrap();
    derived_diagnosis::participants::DerivedSmallHolders::export(&config).unwrap();
    derived_diagnosis::participants::HeldAmount::export(&config).unwrap();
    derived_diagnosis::participants::HeldUnit::export(&config).unwrap();
    derived_diagnosis::participants::DerivedParticipant::export(&config).unwrap();
    derived_diagnosis::participants::DerivedActor::export(&config).unwrap();
    derived_diagnosis::participants::DerivedEndCount::export(&config).unwrap();
    derived_diagnosis::participants::DerivedSighting::export(&config).unwrap();
    derived_diagnosis::participants::DerivedSightingWait::export(&config).unwrap();
    derived_diagnosis::participants::DerivedTransaction::export(&config).unwrap();
    derived_diagnosis::participants::DerivedWaitEdge::export(&config).unwrap();
    derived_diagnosis::participants::DerivedWaitResource::export(&config).unwrap();
    derived_diagnosis::participants::DerivedWaitBlocker::export(&config).unwrap();
    derived_diagnosis::participants::DerivedSharedWait::export(&config).unwrap();
    derived_diagnosis::participants::DerivedWaitCount::export(&config).unwrap();
    derived_diagnosis::participants::DerivedParticipantStatement::export(&config).unwrap();
    derived_diagnosis::participants::DerivedEarlierText::export(&config).unwrap();
    derived_diagnosis::participants::DerivedInnerLock::export(&config).unwrap();
    derived_diagnosis::participants::DerivedStatement::export(&config).unwrap();
    derived_diagnosis::participants::DerivedStatementIdentity::export(&config).unwrap();
    derived_diagnosis::participants::DerivedHistoryMatch::export(&config).unwrap();
    derived_diagnosis::participants::DerivedHistoryPlan::export(&config).unwrap();
    derived_diagnosis::participants::DerivedStatementSupport::export(&config).unwrap();
    derived_diagnosis::participants::DerivedStatementProof::export(&config).unwrap();
    derived_diagnosis::participants::DerivedNarrowing::export(&config).unwrap();
    derived_diagnosis::participants::DerivedUnproven::export(&config).unwrap();
    derived_diagnosis::participants::DerivedUnprovenAt::export(&config).unwrap();
    derived_diagnosis::participants::DerivedReason::export(&config).unwrap();
    derived_diagnosis::participants::DerivedRelation::export(&config).unwrap();
    derived_diagnosis::participants::DerivedRolesAt::export(&config).unwrap();
    derived_diagnosis::participants::DerivedWhen::export(&config).unwrap();
    derived_diagnosis::participants::ResponsibleStatement::export(&config).unwrap();
    derived_diagnosis::participants::ResponsiblePart::export(&config).unwrap();
    derived_diagnosis::participants::DerivedPartProof::export(&config).unwrap();
    derived_diagnosis::responsibility::SeenSession::export(&config).unwrap();
    derived_diagnosis::responsibility::SeenStatement::export(&config).unwrap();
    derived_diagnosis::responsibility::WhenItRan::export(&config).unwrap();
    derived_diagnosis::messages::DerivedIncidentMessages::export(&config).unwrap();
    derived_diagnosis::messages::IncidentEvidenceMessages::export(&config).unwrap();
    blocking::HeadKind::export(&config).unwrap();
    blocking::CaseLink::export(&config).unwrap();
    blocking::KnownBy::export(&config).unwrap();
    blocking::ClientWait::export(&config).unwrap();
    blocking::EarlierTexts::export(&config).unwrap();
    blocking::Contended::export(&config).unwrap();
    blocking::EndedCase::export(&config).unwrap();
    blocking::KnownClient::export(&config).unwrap();
    blocking::LongRequest::export(&config).unwrap();
    blocking::LongRun::export(&config).unwrap();
    blocking::LongRuns::export(&config).unwrap();
    blocking::PausingRequest::export(&config).unwrap();
    blocking::PollWatch::export(&config).unwrap();
    blocking::PollWatches::export(&config).unwrap();
    blocking::RecordedCrowd::export(&config).unwrap();
    blocking::ShortWaits::export(&config).unwrap();
    blocking::SpokenFor::export(&config).unwrap();
    blocking::StillRequest::export(&config).unwrap();
    blocking::UnmeasuredWait::export(&config).unwrap();
    blocking::SameWait::export(&config).unwrap();
    blocking::UsualRun::export(&config).unwrap();
    blocking::UsualRunOf::export(&config).unwrap();
    blocking::WaitCrowd::export(&config).unwrap();
    blocking::WaitHead::export(&config).unwrap();
    blocking::SeenQueue::export(&config).unwrap();
    blocking::WaitRecurrence::export(&config).unwrap();
    blocking::WatchMark::export(&config).unwrap();
    blocking::BlockNode::<()>::export(&config).unwrap();
    blocking::BlockingChain::<()>::export(&config).unwrap();
    blocking::Blocking::<()>::export(&config).unwrap();
    blocking::queue::MetadataQueueCascade::<()>::export(&config).unwrap();
    blocking::queue::MetadataQueueEvidence::<()>::export(&config).unwrap();
    blocking::output::OutputBlockingDependency::<()>::export(&config).unwrap();
    blocking::output::OutputBlockingCase::<()>::export(&config).unwrap();
    blocking::output::OutputBlockingEvidence::<()>::export(&config).unwrap();
    reports::blocking::OutputBlockingReport::<()>::export(&config).unwrap();
    reports::blocking::MetadataQueueReport::<()>::export(&config).unwrap();
    reports::blocking::BlockingReport::<(), (), (), ()>::export(&config).unwrap();
    reports::blocking::MaintenanceBlockingReport::<(), (), (), (), ()>::export(&config).unwrap();
    ResourceDiscoveryRequest::export(&config).unwrap();
    CollectionResource::<()>::export(&config).unwrap();
    OutboxEntry::<()>::export(&config).unwrap();
    OutboxStatus::<()>::export(&config).unwrap();
    secondary_recovery::ReadableSecondaryRecoveryAnswer::export(&config).unwrap();
    read_metrics::NativeReadSettlement::export(&config).unwrap();
}

#[test]
fn informational_integrity_cannot_be_promoted_to_resolved_coverage() {
    let mut coverage = ReferenceCoverage {
        queries: DefinitionCoverage { required: 1, resolved: 0, unresolved: 1 },
        integrity_complete: true,
        ..Default::default()
    };
    assert!(coverage.is_valid());
    assert!(!coverage.complete);
    coverage.complete = true;
    assert!(!coverage.is_valid());
    coverage.queries = DefinitionCoverage { required: 1, resolved: 1, unresolved: 0 };
    assert!(coverage.is_valid());
    coverage.activity = Some(ActivityReferenceCoverage { observations: 1, complete: false });
    assert!(!coverage.is_valid(), "informational reference handling never bypasses the native Activity roster");
}

#[test]
fn inconsistent_or_overflowed_reference_counts_cannot_attest_integrity() {
    for queries in [
        DefinitionCoverage { required: 1, resolved: 1, unresolved: 1 },
        DefinitionCoverage { required: 0, resolved: u32::MAX, unresolved: 1 },
    ] {
        let coverage = ReferenceCoverage { queries, integrity_complete: true, ..Default::default() };
        assert!(!coverage.is_valid());
    }
}

#[test]
fn acquisition_headers_require_explicit_context_and_keep_its_owner() {
    type Completed = SnapshotCaptureHeader<String, String>;
    type Paged = PagedCaptureHeader<String>;
    let frame = description(FIRST, (), 1);
    let execution = Box::new(NativeReadContext {
        target: frame.target,
        partition: frame.partition,
        observed_from: "2026-01-01T10:00:00Z".into(),
        observed_until: "2026-01-01T10:00:01Z".into(),
        database_writable: None,
    });
    for settings_context in [None, Some(String::from("captured"))] {
        let paged = Paged::Acquisition { execution: execution.clone(), settings_context: settings_context.clone() };
        let completed = Completed::Acquisition { execution: execution.clone(), settings_context };
        let mut wire = serde_json::to_value(&completed).unwrap();
        assert_eq!(wire["kind"], "acquisition");
        assert_eq!(serde_json::from_value::<Completed>(wire.clone()).unwrap(), completed);
        assert_eq!(serde_json::from_value::<Paged>(wire.clone()).unwrap(), paged);
        wire["data"].as_object_mut().unwrap().remove("settings_context").unwrap();
        assert!(serde_json::from_value::<Completed>(wire.clone()).is_err());
        assert!(serde_json::from_value::<Paged>(wire).is_err());
    }
}

#[test]
fn the_header_of_a_followed_request_holds_only_what_was_found() {
    type Header = SnapshotCaptureHeader<String, String>;
    let header = Header::FocusedRequest { result: Box::new("observed".into()) };
    let wire = json!({ "kind": "focused-request", "data": { "result": "observed" } });
    assert_eq!(serde_json::to_value(&header).unwrap(), wire);
    assert_eq!(serde_json::from_value::<Header>(wire).unwrap(), header);
    // The engine of the target says whose answer it is, so nobody can claim another beside it.
    let claims = json!({ "kind": "focused-request", "data": { "result": "observed", "engine": "another" } });
    assert!(serde_json::from_value::<Header>(claims).is_err());
    assert!(serde_json::from_value::<Header>(json!({ "kind": "focused-request", "data": {} })).is_err());
}

#[test]
fn an_archive_request_names_the_field_that_breaks_it() {
    let database = DatabaseIdentity::server(FIRST, "orders", "fixture.invalid", 1, None);
    let resource = PublishedResourceSelector {
        namespace_id: "c".repeat(64),
        database: IncidentDatabaseSelector::from_route(&database).unwrap(),
    };
    let hour = |from: &str, until: &str| PublishedResourceWindow {
        from: format!("2020-01-01T{from}:00:00Z"),
        until: format!("2020-01-01T{until}:00:00Z"),
    };
    let named = |result: culprit_model::Result<()>| result.err().map(|error| error.message);
    let says = |field: &'static str| Some(invalid_request_field(field).message);
    assert!(says("as_of").unwrap().contains("as_of"));

    let published = PublishedResourceRequest { as_of: "2020-01-01T12:00:00Z".into(), ..Default::default() };
    assert_eq!(named(published.validate()), None);
    assert_eq!(named(PublishedResourceRequest { page_rows: 0, ..published.clone() }.validate()), says("page_rows"));
    let backwards = Some(hour("09", "08"));
    assert_eq!(named(PublishedResourceRequest { window: backwards, ..published }.validate()), says("window"));

    let comparison = WarehouseWindowComparisonQuery {
        resource: resource.clone(),
        baseline: hour("08", "09"),
        recent: hour("09", "10"),
        as_of: "2020-01-01T12:00:00Z".into(),
    };
    assert_eq!(named(comparison.validate()), None);
    let recent = WarehouseWindowComparisonQuery { recent: hour("10", "09"), ..comparison.clone() };
    assert_eq!(named(recent.validate()), says("recent"));
    let unknown = PublishedResourceSelector { namespace_id: "orders".into(), ..resource.clone() };
    let unknown = WarehouseWindowComparisonQuery { resource: unknown, ..comparison };
    assert_eq!(named(unknown.validate()), says("namespace_id"));

    let artifacts = WarehouseArtifactQuery {
        resource,
        references: Vec::new(),
        full_payloads: false,
        text: WarehouseArtifactTextRead::Inventory { chunk_chars: 0 },
        expected_sql_sha256: None,
    };
    assert_eq!(named(artifacts.validate()), says("text"));
    let artifacts = WarehouseArtifactQuery { text: WarehouseArtifactTextRead::Complete, ..artifacts };
    assert_eq!(named(artifacts.validate()), says("references"));
    let fleet = WarehouseFleetRequest { max_age_seconds: 0, ..Default::default() };
    assert_eq!(named(fleet.validate()), says("max_age_seconds"));
}

#[test]
fn a_recovery_label_shows_names_and_hides_only_what_can_hold_a_password() {
    let shown = |label: &str| matches!(RecoveryLabel::from_configured(label), Some(RecoveryLabel::Named { .. }));
    for name in ["R&D", "Orders #2", "100% sales", "reader@jump.fixture.invalid", "C:/data/shop.db", "::1", "shop?"] {
        assert!(shown(name), "{name}");
    }
    for hidden in [
        "postgres://reader:fixture-secret@db.fixture.invalid",
        "postgres://db.fixture.invalid",
        "reader:fixture-secret@db.fixture.invalid",
        "Server=db;Password=fixture-secret",
        "sqlcmd --password fixture-secret",
        "two\nlines",
        " ",
    ] {
        assert!(!shown(hidden), "{hidden}");
    }
    assert_eq!(RecoveryLabel::from_configured(""), None);
}

fn unused_entries(earlier_run: u64, without_zone: u64, unreadable: u64) -> UnreadFiles {
    UnreadFiles { earlier_run, without_zone, unreadable, ..UnreadFiles::default() }
}

/// The reader of an archive learns it without opening the read.
#[test]
fn a_publication_tells_how_many_failures_a_log_had_and_which_entries_were_of_no_use() {
    use crate::source_observation::PublishedLogRead;
    let publication = |kind: &str, left_out: Option<UnreadFiles>| {
        let source = StateSourceCoverage::collected("native-failures".into(), 2);
        let sources = [source.with_unread_log(left_out.map(UnreadLog::Files))];
        json!({"observation": {"kind": kind, "data": {"snapshot": {"records": 2, "sources": sources}}}})
    };
    let skipped = UnreadFiles { skipped: Some(SkippedEntries::default()), ..unused_entries(0, 0, 0) };
    for (left_out, missing) in [
        (None, None),
        (Some(unused_entries(3, 0, 0)), None),
        (Some(unused_entries(3, 4, 5)), Some(unused_entries(0, 4, 5))),
        (Some(skipped.clone().and(unused_entries(3, 0, 0))), Some(skipped)),
    ] {
        let told = PublishedLogRead::of_publication(&publication("file-feed", left_out.clone()));
        assert_eq!(told, Some(PublishedLogRead { failures: 2, missing }));
        assert_eq!(PublishedLogRead::of_publication(&publication("snapshot", left_out)), None);
    }
}

#[test]
fn a_window_says_what_it_lacks_of_a_log_and_whether_there_is_more() {
    let server = SharedResourceIdentity {
        engine: FIRST,
        kind: culprit_model::SharedResourceKind::Instance,
        namespace: culprit_model::NativeIdentity::new("fixture"),
        native: culprit_model::NativeIdentity::new("orders-primary"),
    };
    let only_there = || culprit_model::LocalizedText::engine("Only the log has it.");
    let unread = |left_out| {
        WarehouseWindowGap::LogNotRead { server: server.clone(), only_there: only_there(), left_out }.explanation()
    };
    let entries = |has_more| LeftOutEntries { files: unused_entries(0, 1, 0), has_more };
    let why = "The time of 1 entry in the server's log doesn't say how it relates to UTC, so the entry was left out. \
               Culprit can read them if the server writes the times of its log in UTC.";
    let more = "There are more such entries in this window.";
    let nothing = "Culprit didn't read the log of orders-primary in this window.";
    assert_eq!(unread(None), format!("{nothing} Only the log has it."));
    assert_eq!(unread(Some(entries(false))), format!("{nothing} {why} Only the log has it."));
    assert_eq!(unread(Some(entries(true))), format!("{nothing} {why} {more} Only the log has it."));
    let a_part = WarehouseWindowGap::LogEntriesMissing { server: server.clone(), left_out: entries(false) };
    assert_eq!(
        a_part.explanation(),
        format!("Culprit read the log of orders-primary in this window, but couldn't use all of it. {why}")
    );
}
