use super::{CurrentRequestWorkSnapshot, FocusedRequestResult, StateSourceCoverage};
use crate::telemetry::{
    ActivityRequestFocus, CollectionDescription, CollectionRequest, CollectionSelection, ExportedRecord,
    SnapshotSelectionFocus, SourceObservation, TelemetryRecord,
};
use crate::telemetry::{FocusedSnapshot, SnapshotDataset, SnapshotInput, StateSnapshotDescription};
use culprit_model::identity::DatabaseIdentity;
use culprit_model::{ActivityKey, Counter, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_model::{ActivityScopeBasis, plan::DefinitionPayload};
use culprit_model::{CaptureIdentity, CaptureRevision, NativeActivityIdentity, SourceContinuity};
use culprit_model::{
    identity::{FocusedRequestBinding, FocusedRequestMembership},
    native_counters::{CounterUnit, NativeCounterSample},
    plan::{REDACTION_VERSION, digest},
};
use culprit_mysql_knowledge::request_work::{
    MysqlCurrentRequestWork, MysqlCurrentRequestWorkObservation, MysqlStageEvent, MysqlStageObservation,
    MysqlStageUnavailable,
};
use culprit_protocol::declared_reads::ReadRow;
use culprit_protocol::{ActivityPopulation, ActivitySnapshotDescription};
use culprit_protocol::{CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, SourcePartition};
pub(in crate::telemetry) mod mssql;

#[test]
fn empty_clickhouse_request_work_requires_its_declared_source_on_replay() {
    require_declared_work_source(crate::test_support::captures::clickhouse_source());
}

#[test]
fn empty_mysql_request_work_requires_its_declared_source_on_replay() {
    require_declared_work_source(source(&snapshot()));
}

#[test]
fn empty_postgres_request_work_requires_its_declared_source_on_replay() {
    require_declared_work_source(source(&postgres::copy_snapshot()));
}

#[test]
fn empty_mssql_request_work_requires_its_declared_source_on_replay() {
    require_declared_work_source(source(&mssql::input()));
}

fn require_declared_work_source(mut source: CollectionDescription) {
    let (mut header, mut result) = {
        let (header, result) = source.observation.current_request_work_result().unwrap();
        (header.clone(), result.clone())
    };
    header.records = 0;
    header.sources = vec![StateSourceCoverage::collected(source.source.clone(), 0)];
    result.membership = FocusedRequestMembership::NotObserved;
    source.observation = SourceObservation::focused_request(header.clone(), Box::new(result.clone()));
    assert!(result.is_valid_source(&source, &header));
    let mut read = CurrentRequestWorkSnapshot {
        source: source.source.clone(),
        context: result.read_context(&source, &header),
        coverage: header.sources[0].clone(),
        result: result.clone(),
        observations: vec![],
    };
    assert!(read.is_valid());

    source.source = "unrelated-source".into();
    header.sources[0].source.clone_from(&source.source);
    source.observation = SourceObservation::focused_request(header.clone(), Box::new(result.clone()));
    assert!(
        !result.is_valid_source(&source, &header),
        "{} accepted a foreign source for an empty answer",
        source.target.engine()
    );
    read.source = source.source;
    read.coverage = header.sources.remove(0);
    assert!(!read.is_valid());
}

fn mysql_point() -> MysqlCurrentRequestWorkObservation {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
    let session = NativeActivityIdentity { id: "42".into(), generation: "73".into() };
    let request = NativeActivityIdentity { id: "91".into(), generation: "0".into() };
    let statement_identity =
        culprit_mysql_knowledge::activity::activity_statement_identity(&session, &request).unwrap();
    MysqlCurrentRequestWorkObservation {
        observed_at: "2020-01-01T12:00:00.5Z".into(),
        actor: ActivityKey { session, request: Some(request), transaction: None },
        database: "sample".into(),
        scope: ActivityScopeBasis::RequestDatabase,
        statement_identity,
        statement: culprit_model::plan::DefinitionPayload::sql_with_grammar(
            "SELECT value FROM sample.items",
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).grammar(),
        ),
        work: Box::new(MysqlCurrentRequestWork {
            thread_id: "73".into(),
            statement_event_id: "91".into(),
            timer_start_ps: "0".into(),
            timer_wait_ps: Some(Counter::new(u64::MAX)),
            rows_examined: Some(Counter::new(9_007_199_254_740_993)),
            rows_sent: None,
            created_tmp_tables: Some(Counter::new(2)),
            created_tmp_disk_tables: Some(Counter::new(0)),
            sort_merge_passes: None,
            stage: MysqlStageObservation::Observed {
                event: Box::new(MysqlStageEvent {
                    thread_id: "73".into(),
                    event_id: "92".into(),
                    nesting_event_id: "91".into(),
                    nesting_event_type: "STATEMENT".into(),
                    event_name: "stage/sql/Creating sort index".into(),
                    timer_start_ps: None,
                    timer_wait_ps: None,
                    work_completed: Some(Counter::new(0)),
                    work_estimated: Some(Counter::new(9_007_199_254_740_993)),
                }),
            },
        }),
    }
}

fn mysql_row(input: &CurrentRequestWorkSnapshot) -> &MysqlCurrentRequestWorkObservation {
    match &input.observations[0].body {
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
            culprit_mysql_knowledge::facts::MysqlFact::CurrentRequestWork(point),
        )) => point,
        _ => panic!(),
    }
}

fn edit_mysql_row(input: &mut CurrentRequestWorkSnapshot, f: impl FnOnce(&mut MysqlCurrentRequestWorkObservation)) {
    let row = &mut input.observations[0];
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
        culprit_mysql_knowledge::facts::MysqlFact::CurrentRequestWork(point),
    )) = &mut row.body
    else {
        panic!()
    };
    f(point);
    if let Ok(key) = point.key() {
        row.key = key;
    }
}

fn snapshot() -> CurrentRequestWorkSnapshot {
    let mut context = super::super::native_read_context::tests::read_context();
    context.target =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::MYSQL, "sample", "owned.invalid", 3306, None)
            .into();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut context.partition else { panic!() };
    member.engine = culprit_portable_roster::engine_ids::MYSQL;
    CurrentRequestWorkSnapshot {
        source: "mysql-current-request-work".into(),
        context,
        coverage: StateSourceCoverage::observed("mysql-current-request-work".into(), 1, false),
        result: FocusedRequestResult {
            focus: None,
            database_writable: Some(true),
            binding: FocusedRequestBinding::Independent,
            membership: FocusedRequestMembership::Observed,
        },
        observations: vec![mysql_sample(mysql_point(), "mysql-current-request-work".into()).unwrap()],
    }
}

fn mysql_sample(
    point: MysqlCurrentRequestWorkObservation,
    source: culprit_protocol::ObservedSourceId,
) -> culprit_model::Result<crate::Observation> {
    let fact = culprit_mysql_knowledge::facts::MysqlFact::CurrentRequestWork(Box::new(point.clone()));
    Ok(crate::Observation::engine_sample(source, point.key()?, fact.into()))
}

fn source(input: &CurrentRequestWorkSnapshot) -> CollectionDescription {
    CollectionDescription {
        target: input.context.target.clone(),
        partition: input.context.partition.clone(),
        source: input.source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::focused_request(
            StateSnapshotDescription {
                dataset: SnapshotDataset::CurrentRequestWork,
                observed_from: input.context.observed_from.clone(),
                observed_until: input.context.observed_until.clone(),
                records: input.coverage.records,
                sources: vec![input.coverage.clone()],
            },
            Box::new(input.result.clone()),
        ),
    }
}

pub(in crate::telemetry) fn focus(
    input: &CurrentRequestWorkSnapshot,
    partition: SourcePartition,
) -> ActivityRequestFocus {
    let roster = culprit_portable_roster::builtin_roster();
    let (actor, scope, statement_identity, statement) = match &input.observations[0].body {
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
            culprit_mysql_knowledge::facts::MysqlFact::CurrentRequestWork(p),
        )) => (&p.actor, p.scope, &p.statement_identity, &p.statement),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::CurrentRequestWork(p),
        )) => (&p.actor, p.scope, &p.statement_identity, &p.statement),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
            culprit_postgres_knowledge::facts::PostgresFact::CurrentRequestWork(p),
        )) => (&p.actor, p.scope, &p.statement_identity, &p.statement),
        _ => panic!(),
    };
    let mut original = super::super::activity::tests::request("42");
    original.key = actor.clone();
    original.database = Some("sample".into());
    original.scope = scope;
    original.statement_identity = Some(statement_identity.clone());
    original.statement = statement.clone();
    let original_source = CollectionDescription {
        target: input.context.target.clone(),
        partition,
        source: crate::source_id::SESSIONS.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            epoch: input.context.partition.native_epoch().map(str::to_string),
            database_writable: input.context.database_writable,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:00Z".into(),
            at: "2020-01-01T12:00:00Z".into(),
            scope: culprit_model::MeasurementScope::Database,
            population: ActivityPopulation::DefaultDatabaseConnections,
            native_rows: 1,
            counted: Default::default(),
            observations: 1,
            coverage: StateSourceCoverage::observed(crate::source_id::SESSIONS.into(), 1, false),
        }),
    };
    let capture = CaptureIdentity {
        observation_id: "original-activity".into(),
        revision: Some(CaptureRevision {
            outbox_id: digest(b"original current-work fixture"),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let exported = ExportedRecord::new_in(
        &original_source,
        &capture,
        original.clone().into(),
        crate::test_support::engine(&roster, &original_source.target.engine()),
    )
    .unwrap();
    let parent =
        DiagnosticEvidenceRef::from_export(&original_source, &digest(b"original manifest"), &exported, 0).unwrap();
    ActivityRequestFocus {
        parent,
        target: original_source.target,
        partition: original_source.partition,
        database_writable: input.context.database_writable,
        source: original_source.source,
        epoch: Some(input.context.partition.native_epoch().unwrap().into()),
        original_observed_at: "2020-01-01T12:00:00Z".into(),
        statement_identity: Some(statement_identity.clone()),
        original,
    }
}

#[test]
fn exact_request_counters_and_untimed_linked_stages_roundtrip_without_inventing_timing_or_work_units() {
    let input = snapshot();
    assert!(input.is_valid());
    let recovered: CurrentRequestWorkSnapshot = serde_json::from_slice(&serde_json::to_vec(&input).unwrap()).unwrap();
    assert_eq!(input, recovered);
    let point = mysql_row(&recovered);
    assert_eq!(point.work.rows_examined, Some(Counter::new(9_007_199_254_740_993)));
    let MysqlStageObservation::Observed { event } = &point.work.stage else { panic!() };
    assert_eq!(event.timer_start_ps, None);
    assert_eq!(event.work_completed, Some(Counter::new(0)));
    assert_eq!(point.work.created_tmp_disk_tables, Some(Counter::new(0)));
    assert!(input.observations[0].fits_request_read(&source(&input)));
}

#[test]
fn current_request_work_requires_database_scope_on_the_snapshot_export_and_reopened_row() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut input = snapshot();
    let source = source(&input);
    let engine = crate::test_support::engine(&roster, &source.target.engine());
    let profile = engine.spec();
    let row = crate::telemetry::TelemetryRecord::Operational(input.observations[0].clone());
    assert!(input.is_valid());
    row.into_export(&source, profile).unwrap().validate_retained_native_row(&source).unwrap();

    input.observations[0].scope = culprit_model::MeasurementScope::Server;
    assert!(!input.is_valid());
    let wrong = crate::telemetry::TelemetryRecord::Operational(input.observations.remove(0));
    let export = wrong.clone().into_export(&source, profile).err().unwrap();
    let reopened = wrong.validate_retained_native_row(&source).unwrap_err();
    assert_eq!(
        export.diagnostic().unwrap().locator_in_test(),
        Some("telemetry.export.followed_request_matches_source")
    );
    assert_eq!(reopened.diagnostic().unwrap().locator_in_test(), export.diagnostic().unwrap().locator_in_test());
}

#[test]
fn current_work_cannot_substitute_a_valid_result_or_clock_from_another_capture() {
    let source = source(&snapshot());
    let (header, result) = source.observation.current_request_work_result().unwrap();
    assert!(result.is_valid_source(&source, header));

    let mut other = result.clone();
    other.database_writable = Some(false);
    assert!(other.is_valid_header(header));
    assert!(other.is_valid_for(&other.read_context(&source, header)));
    assert!(!other.is_valid_source(&source, header));

    let mut later = header.clone();
    later.observed_until = "2020-01-01T12:00:02.000000000Z".into();
    assert!(result.is_valid_header(&later));
    assert!(result.is_valid_for(&result.read_context(&source, &later)));
    assert!(!result.is_valid_source(&source, &later));
}

#[test]
fn a_valid_native_point_requires_its_owner_database_and_acquisition_clock() {
    let read = snapshot();
    let point = mysql_row(&read);
    assert!(read.result.matches_work(&read.context, point));

    let mut foreign = read.context.clone();
    foreign.target =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::POSTGRES, "sample", "owned.invalid", 5432, None)
            .into();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut foreign.partition else { panic!() };
    member.engine = culprit_portable_roster::engine_ids::POSTGRES;
    assert!(foreign.is_valid());
    assert!(!read.result.matches_work(&foreign, point));

    let mut wrong_database = point.clone();
    wrong_database.database = "other".into();
    assert!(wrong_database.is_valid());
    assert!(!read.result.matches_work(&read.context, &wrong_database));

    let mut late = point.clone();
    late.observed_at = "2020-01-02T00:00:00Z".into();
    assert!(late.is_valid());
    assert!(!read.result.matches_work(&read.context, &late));
}

#[test]
fn thread_statement_event_timer_and_native_stage_parent_mismatches_never_attach_work() {
    for case in ["thread", "event", "start", "statement", "stage-thread", "stage-parent", "stage-type", "stage-event"] {
        let mut input = snapshot();
        edit_mysql_row(&mut input, |point| match case {
            "thread" => point.work.thread_id = "74".into(),
            "event" => point.work.statement_event_id = "92".into(),
            "start" => point.work.timer_start_ps = "1".into(),
            "statement" => point.statement_identity = NativeIdentity::new("another-statement"),
            _ => {
                let MysqlStageObservation::Observed { event } = &mut point.work.stage else { panic!() };
                match case {
                    "stage-thread" => event.thread_id = "74".into(),
                    "stage-parent" => event.nesting_event_id = "90".into(),
                    "stage-type" => event.nesting_event_type = "STAGE".into(),
                    _ => event.event_id = event.nesting_event_id.clone(),
                }
            }
        });
        assert!(!input.is_valid(), "{case}");
    }
}

#[test]
fn stage_absence_disabled_permissions_and_unlinked_parentage_remain_different_native_states() {
    let mut values = Vec::new();
    for stage in [
        MysqlStageObservation::NotObserved,
        MysqlStageObservation::Unlinked,
        MysqlStageObservation::Unavailable { reason: MysqlStageUnavailable::InstrumentationDisabled },
        MysqlStageObservation::Unavailable { reason: MysqlStageUnavailable::PermissionDenied },
        MysqlStageObservation::Unavailable { reason: MysqlStageUnavailable::Unsupported },
    ] {
        let mut input = snapshot();
        edit_mysql_row(&mut input, |point| point.work.stage = stage);
        assert!(input.is_valid());
        values.push(serde_json::to_string(&mysql_row(&input).work.stage).unwrap());
    }
    values.sort();
    values.dedup();
    assert_eq!(values.len(), 5);
}

#[test]
fn unknown_original_member_identity_never_becomes_matched_from_the_current_reader() {
    let mut input = snapshot();
    let SourcePartition::InstanceLocal { member: _, epoch } = &input.context.partition else { panic!() };
    input.result.focus =
        Some(Box::new(focus(&input, SourcePartition::InstanceLocal { member: None, epoch: epoch.clone() })));
    input.result.binding = FocusedRequestBinding::UnverifiedOriginalScope;
    assert!(!input.is_valid(), "an incomplete original local owner cannot supply a durable focus");
    input.result.focus = Some(Box::new(focus(&input, SourcePartition::Target)));
    assert!(input.is_valid(), "a logical original namespace stays explicitly unverified");
    input.result.binding = FocusedRequestBinding::Matched;
    assert!(!input.is_valid());
    input.result.focus = Some(Box::new(focus(&input, input.context.partition.clone())));
    assert!(input.is_valid());
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut input.context.partition else { panic!() };
    member.native.id = "another-instance".into();
    input.result.binding = FocusedRequestBinding::UnverifiedOriginalScope;
    assert!(!input.is_valid(), "a changed qualified owner is not an unknown original owner");
    let SourcePartition::InstanceLocal { epoch, .. } = &mut input.context.partition else { panic!() };
    *epoch = None;
    assert!(!input.is_valid(), "a missing epoch cannot hide a known conflicting member");
}

#[test]
fn readback_gaps_preserve_the_native_membership_and_foreign_or_session_context_is_not_upgraded() {
    let mut input = snapshot();
    edit_mysql_row(&mut input, |point| point.scope = ActivityScopeBasis::SessionDatabase);
    assert!(input.is_valid());
    assert_eq!(mysql_row(&input).scope, ActivityScopeBasis::SessionDatabase);
    edit_mysql_row(&mut input, |point| point.database = "other".into());
    assert!(!input.is_valid());
    input = snapshot();
    input.observations.clear();
    assert!(!input.is_valid());
    assert!(input.is_valid_read(false));
    assert_eq!(input.result.membership, FocusedRequestMembership::Observed);
    assert_eq!(input.coverage.records, 1);
    input.coverage.records = 0;
    assert!(!input.is_valid_read(false));
}

#[test]
fn export_sanitizes_sql_without_changing_exact_work_or_native_event_identity() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut input = snapshot();
    let private = "SELECT 'private-literal' FROM sample.items";
    edit_mysql_row(&mut input, |point| {
        point.statement = DefinitionPayload::Available {
            text: private.into(),
            sha256: culprit_model::Digest::sha256(private.as_bytes()),
            redaction_version: REDACTION_VERSION,
            recompile_on_execution: None,
            is_cut: false,
        };
    });
    let point = mysql_row(&input).clone();
    let exported = ExportedRecord::new_in(
        &source(&input),
        &CaptureIdentity { observation_id: "current-work".into(), revision: None },
        TelemetryRecord::Operational(mysql_sample(point.clone(), input.source.as_str().into()).unwrap()),
        crate::test_support::engine(&roster, &source(&input).target.engine()),
    )
    .unwrap();
    let encoded = serde_json::to_string(&exported).unwrap();
    assert!(!encoded.contains("private-literal"));
    let TelemetryRecord::Operational(crate::Observation {
        body:
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
                culprit_mysql_knowledge::facts::MysqlFact::CurrentRequestWork(observed),
            )),
        ..
    }) = exported.record
    else {
        panic!()
    };
    assert_eq!(point.work, observed.work);
    assert_eq!(point.statement_identity, observed.statement_identity);
}

pub(in crate::telemetry) mod postgres;

pub(in crate::telemetry) fn focused_snapshot_request_fixture() -> (CollectionDescription, CollectionRequest) {
    let mut input = snapshot();
    let focus = focus(&input, input.context.partition.clone());
    input.result.focus = Some(Box::new(focus.clone()));
    input.result.binding = FocusedRequestBinding::Matched;
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_request_snapshot(SnapshotDataset::CurrentRequestWork, Box::new(focus)),
        budget: CollectionBudget::default(),
    };
    (source(&input), request)
}

/// Otherwise another server is asked about whoever has the same session number there.
#[test]
fn current_work_is_asked_for_only_where_the_request_was_seen() {
    let (_, request) = focused_snapshot_request_fixture();
    let CollectionSelection::Snapshot { dataset, input: Some(SnapshotInput::Focused { focus, partition: None }) } =
        &request.selection
    else {
        unreachable!()
    };
    let asked = FocusedSnapshot::bind(*dataset, focus, None).unwrap();
    assert!(asked.validate(&CollectionSubject::Database).is_ok());
    let SnapshotSelectionFocus::Request(focus) = focus else { unreachable!() };
    let resource = SharedResourceIdentity {
        engine: focus.target.engine(),
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("deployment"),
        native: NativeIdentity::new("one"),
    };
    assert!(asked.validate(&CollectionSubject::Shared { resource }).is_err());
}

#[test]
fn the_current_work_receipt_and_wire_rows_keep_the_original_request_and_population() {
    use culprit_protocol::request_work::FocusedRequestRead;
    let mut original = snapshot();
    original.result.focus = Some(Box::new(focus(&original, original.context.partition.clone())));
    original.result.binding = FocusedRequestBinding::Matched;
    assert!(original.is_valid());
    let mut read = FocusedRequestRead {
        context: original.context.clone(),
        coverage: original.coverage.clone(),
        outcome: original.result.outcome(),
        observations: vec![mysql_point()],
    };
    let bind = |read| crate::adapter_capture::current_work_snapshot(read, original.result.focus.clone(), mysql_sample);
    let snapshot = bind(read.clone()).unwrap();
    assert_eq!(snapshot, original);
    let frame = crate::adapter_capture::current_work_frame(snapshot);
    assert_eq!(serde_json::to_vec(&frame.description).unwrap(), serde_json::to_vec(&source(&original)).unwrap());
    assert_eq!(frame.records, vec![TelemetryRecord::Operational(original.observations[0].clone())]);

    read.coverage.records = 0;
    assert!(bind(read.clone()).is_err());
    read.coverage = original.coverage.clone();
    read.observations.clear();
    assert!(bind(read).is_err());
}

#[test]
fn the_database_request_focus_belongs_to_one_dataset_and_partition() {
    let (_, request) = focused_snapshot_request_fixture();
    let dataset = SnapshotDataset::CurrentRequestWork;
    let selected = &request.selection;
    let original = selected.database_request_focus(dataset).unwrap();
    assert_eq!(selected.focus(), Some(original));
    assert!(selected.database_request_focus(SnapshotDataset::MaintenanceProgress).is_none());
    let shared = CollectionSelection::shared_request_snapshot(dataset, original.clone(), original.partition.clone());
    assert_eq!(shared.focus(), Some(original));
    assert!(shared.database_request_focus(dataset).is_none());
    let blocking = CollectionSelection::focused_blocking(original.clone());
    assert_eq!(blocking.focus(), Some(original));
    assert!(blocking.database_request_focus(dataset).is_none());
}

#[test]
fn current_work_export_reports_source_admission_shape_and_foreign_points_separately() {
    let roster = culprit_portable_roster::builtin_roster();
    use crate::{Observation, ObservationBody, facts::EngineFact};
    use culprit_postgres_knowledge::facts::PostgresFact;
    let mut input = snapshot();
    let source = source(&input);
    let valid = TelemetryRecord::Operational(input.observations[0].clone());
    assert!(valid.into_export(&source, crate::test_support::engine(&roster, &source.target.engine()).spec()).is_ok());

    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
        budget: CollectionBudget::default(),
    };
    let error = source.matches_request(&request).unwrap_err();
    assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("telemetry.request.history_request_bounds"));

    let (focused_source, mut focused_request) = focused_snapshot_request_fixture();
    assert!(focused_source.matches_request(&focused_request).is_ok());
    let CollectionSelection::Snapshot {
        input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(focus), .. }),
        ..
    } = &mut focused_request.selection
    else {
        unreachable!()
    };
    focus.parent.manifest_sha256 = digest(b"another admitted original").into();
    let error = focused_source.matches_request(&focused_request).unwrap_err();
    assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("telemetry.request.focused_snapshot_focus_matches"));

    let mut wrong_label = input.observations[0].clone();
    wrong_label.source = "unlisted".into();
    let wrong_kind = Observation::sample(
        input.source.clone(),
        "wrong-kind",
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::ReadableSecondaryRecoveryScope)),
    );
    let wrong_shape = Observation::sample(
        input.source.clone(),
        "wrong-shape",
        ObservationBody::CounterSample(NativeCounterSample::gauge(
            "fixture",
            1,
            CounterUnit::Count,
            culprit_model::MeasurementScope::Database,
            "database",
            "test metric",
        )),
    );
    edit_mysql_row(&mut input, |point| point.database = "foreign".into());
    let other_owner = input.observations.remove(0);
    for (row, expected) in [
        (wrong_label, "telemetry.export.operational_stream_and_source_match"),
        (wrong_shape, "telemetry.export.followed_request_row_shape"),
        (other_owner, "telemetry.export.followed_request_matches_source"),
        (wrong_kind, "telemetry.export.followed_request_matches_source"),
    ] {
        let error = TelemetryRecord::Operational(row)
            .into_export(&source, crate::test_support::engine(&roster, &source.target.engine()).spec())
            .err()
            .unwrap();
        assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some(expected));
    }
}

fn clickhouse_snapshot() -> CurrentRequestWorkSnapshot {
    use culprit_clickhouse_knowledge::evidence::{
        ClickHouseProcessInterval, ClickhouseFact, CurrentRequestWork, RequestCounters, RequestWorkScope,
    };
    use culprit_model::Counter;

    let source = crate::test_support::captures::clickhouse_source();
    let (header, result) = source.observation.current_request_work_result().unwrap();
    let focus = result.focus.as_deref().unwrap();
    let point = CurrentRequestWork {
        observed_at: "2020-01-01T12:00:01.5Z".into(),
        actor: focus.original.key.clone(),
        database: focus.original.database.clone().unwrap(),
        scope: RequestWorkScope::SessionDatabase,
        statement_identity: focus.statement_identity.clone().unwrap(),
        statement: focus.original.statement.clone(),
        work: RequestCounters {
            elapsed_us: Counter::new(30_000_000),
            read_rows: Counter::new(32),
            read_bytes: Counter::new(4096),
            written_rows: Counter::new(0),
            written_bytes: Counter::new(0),
            memory_bytes: None,
            cpu_us: None,
            slept_us: None,
        },
        interval: ClickHouseProcessInterval { before_seconds: 100, after_seconds: 100 },
    };
    let fact = ClickhouseFact::CurrentRequestWork(Box::new(point));
    CurrentRequestWorkSnapshot {
        source: source.source.clone(),
        context: result.read_context(&source, header),
        coverage: header.sources[0].clone(),
        result: result.clone(),
        observations: vec![
            crate::adapter_capture::engine_sample(
                source.source.as_str(),
                fact.capture_key(&source.source).unwrap(),
                fact,
            )
            .unwrap(),
        ],
    }
}

#[test]
fn every_engine_binds_its_running_request_and_masks_the_statement_it_shows() {
    use crate::facts::EngineFact;

    let raw = "SELECT 'private-value'";
    let unmasked = DefinitionPayload::Available {
        text: raw.into(),
        sha256: culprit_model::Digest::sha256(raw.as_bytes()),
        redaction_version: REDACTION_VERSION,
        recompile_on_execution: None,
        is_cut: false,
    };
    let roster = culprit_portable_roster::builtin_roster();
    for input in [snapshot(), postgres::copy_snapshot(), mssql::input(), clickhouse_snapshot()] {
        let engine = input.context.target.engine();
        assert!(input.is_valid(), "{engine:?}");
        let mut wire = serde_json::to_value(input.observations[0].body.engine_fact().unwrap()).unwrap();
        wire["fact"]["data"]["statement"] = serde_json::to_value(&unmasked).unwrap();
        let mut fact: EngineFact = serde_json::from_value(wire).unwrap();
        assert_eq!(fact.current_request_statement(), Some(&unmasked), "{engine:?}");
        assert!(
            fact.definition_fields("/fact").iter().any(|field| field.payload == &unmasked),
            "{engine:?} publishes the statement as a definition"
        );
        fact.redact_sample(crate::test_support::engine(&roster, &engine).grammar());
        let Some(DefinitionPayload::Available { text, .. }) = fact.current_request_statement() else {
            panic!("{engine:?} keeps the shape of the statement")
        };
        assert!(text.starts_with("SELECT") && !text.contains("private-value"), "{engine:?}: {text}");
    }
}
