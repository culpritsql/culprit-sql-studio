//! Synthetic selected PostgreSQL COPY points use the same receipt/export framework as MySQL work.
use super::{
    Case, CollectionDescription, CollectionRequest, CollectionSelection, CurrentRequestWorkProfile, ExportedRecord,
    FROM, FocusedRequestResult, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord, UNTIL,
    focus_from_original,
};
use culprit_model::CaptureIdentity;
use culprit_model::Counter;
use culprit_model::{
    ActivityKey, ActivityScopeBasis, NativeActivityIdentity,
    coverage::StateSourceCoverage,
    identity::{FocusedRequestBinding, FocusedRequestMembership, NativeIdentity},
    plan::DefinitionPayload,
    time::SourceContinuity,
};
use culprit_postgres_knowledge::request_work::{
    PostgresCopyCommand, PostgresCopyIo, PostgresCopyProgress, copy::PostgresCopyWorkObservation,
};
use culprit_protocol::{ActivityPopulation, CollectionBudget, CollectionSubject, SourcePartition};

#[derive(Clone, Copy)]
enum CopyCase {
    Matched,
    LogicalOriginal,
    Partial,
    Missing,
    Changed,
    Denied,
    LongSql,
}

pub fn postgres_copy_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    [
        CopyCase::Matched,
        CopyCase::LogicalOriginal,
        CopyCase::Partial,
        CopyCase::Missing,
        CopyCase::Changed,
        CopyCase::Denied,
        CopyCase::LongSql,
    ]
    .into_iter()
    .map(evidence)
    .collect()
}

fn evidence(case: CopyCase) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let roster = culprit_portable_roster::builtin_roster();
    let sql = if matches!(case, CopyCase::LongSql) {
        format!(
            "COPY (SELECT {} FROM orders) TO STDOUT",
            (0..180).map(|column| format!("private_copy_column_{column}")).collect::<Vec<_>>().join(",")
        )
    } else {
        "COPY (SELECT id FROM orders) TO STDOUT".into()
    };
    let (mut source, mut original) = super::original(Case::Matched, &sql);
    source.target = culprit_model::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        "db",
        "fixture.invalid",
        5432,
        None,
    )
    .into();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else { panic!() };
    member.engine = culprit_portable_roster::engine_ids::POSTGRES;
    member.namespace = NativeIdentity::new("pg-native-test-namespace");
    member.native = NativeIdentity::new("pg-native-test-member");
    if matches!(case, CopyCase::LogicalOriginal) {
        source.partition = SourcePartition::Target;
    }
    source.source = "pg_stat_activity".into();
    let SourceObservation::Activity { snapshot: frame, .. } = &mut source.observation else { panic!() };
    frame.population = ActivityPopulation::ClientBackends;
    frame.coverage.source = source.source.clone();
    original.key = ActivityKey {
        session: NativeActivityIdentity { id: "7".into(), generation: "2020-01-01T10:00:00.000001Z".into() },
        request: Some(NativeActivityIdentity {
            id: "statement".into(),
            generation: "2020-01-01T11:00:00.000002Z".into(),
        }),
        transaction: None,
    };
    original.scope = ActivityScopeBasis::SessionDatabase;
    original.state = "active".into();
    original.command = None;
    original.statement_identity = Some(culprit_postgres_knowledge::family::activity::statement_identity(
        &original.key.session.id,
        &original.key.session.generation,
        &original.key.request.as_ref().unwrap().generation,
    ));
    original.statement = DefinitionPayload::sql_with_grammar(
        &sql,
        roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap().grammar(),
    );
    let focus = focus_from_original(source, original);
    let binding = match case {
        CopyCase::LogicalOriginal => FocusedRequestBinding::UnverifiedOriginalScope,
        CopyCase::Missing => FocusedRequestBinding::ParticipantMissing,
        CopyCase::Changed => FocusedRequestBinding::ParticipantChanged,
        _ => FocusedRequestBinding::Matched,
    };
    let membership = match case {
        CopyCase::Missing | CopyCase::Changed => FocusedRequestMembership::NotObserved,
        CopyCase::Denied => FocusedRequestMembership::Unavailable,
        _ => FocusedRequestMembership::Observed,
    };
    let rows = if membership == FocusedRequestMembership::Observed {
        let point = PostgresCopyWorkObservation {
            observed_at: FROM.into(),
            actor: focus.original.key.clone(),
            database: "db".into(),
            scope: ActivityScopeBasis::SessionDatabase,
            statement_identity: focus.statement_identity.clone().unwrap(),
            statement: DefinitionPayload::sql_with_grammar(
                &sql,
                roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap().grammar(),
            ),
            progress: Box::new(PostgresCopyProgress {
                database_oid: "16384".into(),
                relation_oid: "0".into(),
                command: PostgresCopyCommand::To,
                io_type: PostgresCopyIo::Pipe,
                bytes_processed: Some(Counter::new(9_007_199_254_740_993)),
                bytes_total: Some(Counter::new(0)),
                tuples_processed: Some(Counter::new(9_007_199_254_740_993)),
                tuples_excluded: Some(Counter::new(0)),
                tuples_skipped: None,
            }),
        };
        vec![TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
            "pg_stat_progress_copy",
            point.key().unwrap(),
            point.into(),
        ))]
    } else {
        vec![]
    };
    let complete = matches!(case, CopyCase::Matched | CopyCase::LongSql);
    let coverage = if matches!(case, CopyCase::Denied) {
        StateSourceCoverage::unavailable(
            "pg_stat_progress_copy".into(),
            culprit_model::ErrorCode::PermissionDenied,
            None,
        )
    } else {
        StateSourceCoverage::observed("pg_stat_progress_copy".into(), rows.len() as u32, complete)
    };
    let mut partition = focus.partition.clone();
    if partition == SourcePartition::Target {
        let (actual, _) = super::original(Case::Matched, &sql);
        partition = actual.partition;
        let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut partition else { panic!() };
        member.engine = culprit_portable_roster::engine_ids::POSTGRES;
        member.namespace = NativeIdentity::new("pg-native-test-namespace");
        member.native = NativeIdentity::new("pg-native-test-member");
    }
    let source = CollectionDescription {
        target: focus.target.clone(),
        partition,
        source: "pg_stat_progress_copy".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::current_request_work(
            CurrentRequestWorkProfile::PostgresCopy,
            StateSnapshotDescription {
                dataset: SnapshotDataset::CurrentRequestWork,
                observed_from: FROM.into(),
                observed_until: UNTIL.into(),
                records: rows.len() as u32,
                sources: vec![coverage],
            },
            Box::new(FocusedRequestResult {
                focus: Some(Box::new(focus.clone())),
                database_writable: Some(true),
                binding,
                membership,
            }),
        ),
    };
    assert!(
        source
            .matches_request(&CollectionRequest {
                subject: CollectionSubject::Database,
                selection: CollectionSelection::focused_request_snapshot(
                    SnapshotDataset::CurrentRequestWork,
                    Box::new(focus)
                ),
                budget: CollectionBudget::default()
            })
            .is_ok()
    );
    for row in &rows {
        ExportedRecord::new_in(
            &source,
            &CaptureIdentity { observation_id: "controlled-copy".into(), revision: None },
            row.clone(),
            roster.require(&source.target.engine()).unwrap(),
        )
        .unwrap();
    }
    (source, rows)
}
