//! Exact native cache-entry fixtures; these are not a query-hash aggregate or native cost qualification.

use crate::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_mssql::{
    facts::scan::edit_statement_grants,
    plan_cache::{grants::StatementGrantStatistics, runtime::CachedStatementContext},
};

use culprit_mssql_portable::reports::statements::CachedStatementIdentity;

use crate::{SnapshotDraft as Snapshot, telemetry::*};
use culprit_model::{
    CaptureIdentity,
    coverage::StateSourceCoverage,
    finding::OriginalRow,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    time::SourceContinuity,
    workload::StatementOrigin,
};
use culprit_model::{coverage::SourceState, time::ResetMarker};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{CollectionTarget, SourcePartition};

pub(crate) fn read(snapshot: &Snapshot) -> StatementGrantSnapshot {
    let statement = "SELECT value FROM dbo.grant_input";
    let row = StatementGrantStatistics {
        context: CachedStatementContext {
            identity: CachedStatementIdentity {
                twin: 0,
                plan_handle: "0x0102".into(),
                sql_handle: "0x0304".into(),
                statement_start_bytes: 0,
                statement_end_bytes: -1,
                created_without_offset: "2026-11-01T10:00:00.003".into(),
                plan_generation: "1".into(),
            },
            database_id: 7,
            query_hash: Some("0x0123456789ABCDEF".into()),
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            source_text_bytes: Some(Counter::new(statement.encode_utf16().count() as u64 * 2)),
            source_text_complete: true,
        },
        statement: {
            let engine_id = culprit_portable_roster::engine_ids::MSSQL;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            culprit_model::plan::DefinitionPayload::sql_with_grammar(statement, owner.grammar())
        },
        available_columns: [
            "execution_count",
            "last_execution_time",
            "total_grant_kb",
            "total_used_grant_kb",
            "last_grant_kb",
            "last_used_grant_kb",
            "min_grant_kb",
            "min_used_grant_kb",
            "max_grant_kb",
            "max_used_grant_kb",
        ]
        .map(str::to_string)
        .to_vec(),
        executions: Some(Counter::new(40)),
        last_execution_without_offset: Some("2026-11-03T11:59:00.003".into()),
        total_grant_kibibytes: Some(Counter::new(2_u64 * 1024 * 1024 * 40)),
        total_used_kibibytes: Some(Counter::new(40_u64 * 1024 * 40)),
        last_grant_kibibytes: Some(Counter::new(2_u64 * 1024 * 1024)),
        last_used_kibibytes: Some(Counter::new(40_u64 * 1024)),
        min_grant_kibibytes: Some(Counter::new(1024_u64 * 1024)),
        min_used_kibibytes: Some(Counter::new(10_u64 * 1024)),
        max_grant_kibibytes: Some(Counter::new(3_u64 * 1024 * 1024)),
        max_used_kibibytes: Some(Counter::new(80_u64 * 1024)),
        reset: ResetMarker::Unknown,
    };
    let source = culprit_mssql::read_sources::activity::STATEMENT_GRANTS.id.to_string();
    StatementGrantSnapshot {
        capture: CaptureIdentity { observation_id: "grant-read-a".into(), revision: None },
        description: CollectionDescription {
            target: CollectionTarget::Database(snapshot.database_identity()),
            partition: SourcePartition::InstanceLocal {
                member: Some(SharedResourceIdentity {
                    engine: culprit_portable_roster::engine_ids::MSSQL,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("test-instance-namespace"),
                    native: NativeIdentity::new("native-member-a"),
                }),
                epoch: Some("native-process-generation-1".into()),
            },
            source: source.clone(),
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::StatementGrants)),
                observed_from: "2026-11-03T12:00:00Z".into(),
                observed_until: "2026-11-03T12:00:00.020Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::observed(source, 1, false)],
            }),
            continuity: SourceContinuity::Unverified,
        },
        observations: vec![row],
    }
}

/// How a finding names the first row of this read.
pub(crate) fn original_row(read: &StatementGrantSnapshot) -> OriginalRow {
    let identity = &read.observations[0].context.identity;
    OriginalRow {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        source: culprit_model::SourceId::from_static(culprit_mssql::read_sources::activity::STATEMENT_GRANTS.id),
        capture: read.capture.clone(),
        named_by: identity.columns(),
        snapshot_key: read.key().unwrap(),
        observation_key: identity.row_name().unwrap().into_text(),
    }
}

pub(crate) fn install(snapshot: &mut Snapshot) {
    let read = read(snapshot);
    assert!(read.is_valid());
    edit_statement_grants(snapshot, |reads| *reads = vec![read]);
    snapshot.sources.retain(|source| source.source != culprit_mssql::read_sources::activity::STATEMENT_GRANTS.id);
    snapshot.sources.push(culprit_model::coverage::SourceOutcome {
        source: culprit_model::SourceId::parse(culprit_mssql::read_sources::activity::STATEMENT_GRANTS.id)
            .expect("a valid source identifier"),
        state: SourceState::Partial,
        reason: Some(culprit_model::LocalizedText::engine("Bounded native cache selection")),
    });
}
