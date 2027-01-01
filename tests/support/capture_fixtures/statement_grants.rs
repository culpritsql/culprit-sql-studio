//! Synthetic original cache-entry facts exercise transport fidelity; no production cost or ownership is inferred.
use super::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord};
use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_model::{DatabaseIdentity, ErrorCode, ResetMarker};
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::{DefinitionPayload, PayloadUnavailable},
    time::SourceContinuity,
    workload::StatementOrigin,
};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::plan_cache::{grants::StatementGrantStatistics, runtime::CachedStatementContext};
use culprit_mssql::reads::ReadRow;
use culprit_mssql_portable::reports::statements::CachedStatementIdentity;
use culprit_protocol::{CollectionTarget, SourcePartition};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatementGrantCase {
    Complete,
    Partial,
    UnknownOwner,
    UnavailableStatement,
    Empty,
    UnavailableSource,
    LargeStatement,
}

pub fn statement_grant_evidence_cases() -> Vec<(StatementGrantCase, CollectionDescription, Vec<TelemetryRecord>)> {
    [
        StatementGrantCase::Complete,
        StatementGrantCase::Partial,
        StatementGrantCase::UnknownOwner,
        StatementGrantCase::UnavailableStatement,
        StatementGrantCase::Empty,
        StatementGrantCase::UnavailableSource,
    ]
    .into_iter()
    .map(|case| {
        let (source, records) = statement_grant_evidence(case);
        (case, source, records)
    })
    .collect()
}

pub fn statement_grant_evidence(case: StatementGrantCase) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mut first = native_grant();
    let mut second = first.clone();
    second.context.identity.plan_handle = "0xAABB".into();
    second.context.identity.sql_handle = "0xCCDD".into();
    second.context.identity.plan_generation = "2".into();
    second.executions = Some(Counter::new(9_007_199_254_740_993));
    second.total_grant_kibibytes = Some(Counter::new(9_007_199_254_740_993));
    second.total_used_kibibytes = Some(Counter::new(0));
    second.last_grant_kibibytes = Some(Counter::new(1));
    second.last_used_kibibytes = Some(Counter::new(0));
    second.min_grant_kibibytes = Some(Counter::new(1));
    second.min_used_kibibytes = Some(Counter::new(0));
    second.max_grant_kibibytes = Some(Counter::new(1));
    second.max_used_kibibytes = Some(Counter::new(0));
    if case == StatementGrantCase::UnavailableStatement {
        first.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
        second.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized };
    }
    if case == StatementGrantCase::LargeStatement {
        let text = format!(
            "SELECT {} FROM dbo.grant_input",
            (0..50).map(|index| format!("[éééééééééé{index}]")).collect::<Vec<_>>().join(",")
        );
        assert!(text.encode_utf16().count() <= 1024, "within the native reader's statement prefix bound");
        assert!(text.len() > 1024, "the warehouse preview is bounded in UTF-8 bytes");
        first.context.source_text_bytes = Some(Counter::new(text.encode_utf16().count() as u64 * 2));
        first.statement = DefinitionPayload::sql_with_grammar(
            &text,
            roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
        );
    }
    let records = if matches!(case, StatementGrantCase::Empty | StatementGrantCase::UnavailableSource) {
        Vec::new()
    } else {
        [first, second]
            .into_iter()
            .map(|row| {
                assert!(row.is_valid());
                TelemetryRecord::Operational(culprit_core::Observation::sample(
                    culprit_mssql::read_sources::activity::STATEMENT_GRANTS.id,
                    row.context.identity.row_name().unwrap().into_text(),
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        crate::capture_fixtures::MssqlFact::MssqlStatementGrants(Box::new(row)),
                    )),
                ))
            })
            .collect::<Vec<_>>()
    };
    let qualified = case != StatementGrantCase::UnknownOwner;
    let coverage = if case == StatementGrantCase::UnavailableSource {
        StateSourceCoverage::unavailable(
            culprit_mssql::read_sources::activity::STATEMENT_GRANTS.id.into(),
            ErrorCode::PermissionDenied,
            None,
        )
    } else {
        StateSourceCoverage::observed(
            culprit_mssql::read_sources::activity::STATEMENT_GRANTS.id.into(),
            records.len() as u32,
            qualified && case != StatementGrantCase::Partial,
        )
    };
    let source = CollectionDescription {
        target: CollectionTarget::Database(DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "fixture",
            "fixture.invalid",
            1433,
            None,
        )),
        partition: SourcePartition::InstanceLocal {
            member: qualified.then(|| SharedResourceIdentity {
                engine: culprit_portable_roster::engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("synthetic-instance-namespace"),
                native: NativeIdentity::new("native-member-a"),
            }),
            epoch: qualified.then(|| "native-process-generation-1".into()),
        },
        source: culprit_mssql::read_sources::activity::STATEMENT_GRANTS.id.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::StatementGrants)),
            observed_from: "2020-01-01T06:00:00Z".into(),
            observed_until: "2020-01-01T06:00:01Z".into(),
            records: records.len() as u32,
            sources: vec![coverage],
        }),
    };
    (source, records)
}

fn native_grant() -> StatementGrantStatistics {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let text = "SELECT value FROM dbo.grant_input WHERE id=9264";
    StatementGrantStatistics {
        context: CachedStatementContext {
            identity: CachedStatementIdentity {
                twin: 0,
                plan_handle: "0x0102".into(),
                sql_handle: "0x0304".into(),
                statement_start_bytes: 0,
                statement_end_bytes: -1,
                created_without_offset: "2019-12-31T22:00:00.003".into(),
                plan_generation: "1".into(),
            },
            database_id: 7,
            query_hash: Some("0x0123456789ABCDEF".into()),
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            source_text_bytes: Some(Counter::new(text.encode_utf16().count() as u64 * 2)),
            source_text_complete: true,
        },
        statement: DefinitionPayload::sql_with_grammar(
            text,
            roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
        ),
        available_columns: [
            "execution_count",
            "total_grant_kb",
            "total_used_grant_kb",
            "last_grant_kb",
            "last_used_grant_kb",
            "min_grant_kb",
            "min_used_grant_kb",
            "max_grant_kb",
            "max_used_grant_kb",
            "last_execution_time",
        ]
        .map(str::to_string)
        .to_vec(),
        executions: Some(Counter::new(40)),
        last_execution_without_offset: Some("2020-01-01T02:59:59.997".into()),
        total_grant_kibibytes: Some(Counter::new(83_886_080)),
        total_used_kibibytes: Some(Counter::new(1_638_400)),
        last_grant_kibibytes: Some(Counter::new(102_400)),
        last_used_kibibytes: Some(Counter::new(61_440)),
        min_grant_kibibytes: Some(Counter::new(102_400)),
        min_used_kibibytes: Some(Counter::new(10_240)),
        max_grant_kibibytes: Some(Counter::new(3_145_728)),
        max_used_kibibytes: Some(Counter::new(81_920)),
        reset: ResetMarker::Unknown,
    }
}

pub fn assert_statement_grant_capture(
    capture: &culprit_core::evidence::EvidenceCapture,
    source: &CollectionDescription,
    records: &[TelemetryRecord],
) {
    crate::capture_fixtures::assert_operational_capture(capture, source, records);
    assert_eq!(
        source.observation.snapshot().unwrap().dataset,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::StatementGrants))
    );
    assert!(matches!(source.partition, SourcePartition::InstanceLocal { .. }));
    for row in capture.records() {
        let fields = row.row().record.definition_payloads().collect::<Vec<_>>();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].pointer, "/record/data/body/data/fact/data/statement");
    }
}
