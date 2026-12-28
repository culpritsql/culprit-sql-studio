use culprit_model::Counter;

use super::bind_statement_grants;
use culprit_model::{
    CaptureIdentity, DatabaseIdentity, NativeIdentity, ResetMarker, SharedResourceIdentity, SharedResourceKind,
    SourceState, plan::DefinitionPayload, workload::StatementOrigin,
};
use culprit_mssql::plan_cache::{
    grants::{StatementGrantRead, StatementGrantStatistics},
    runtime::{CachedStatementContext, CachedStatementIdentity},
};
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};

fn grant_context(from: &str, until: &str, qualified_member: bool) -> NativeReadContext {
    NativeReadContext {
        target: CollectionTarget::Database(DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "shop",
            "fixture.invalid",
            1433,
            None,
        )),
        partition: SourcePartition::InstanceLocal {
            member: qualified_member.then(|| SharedResourceIdentity {
                engine: culprit_portable_roster::engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("fixture-instance"),
                native: NativeIdentity::new("node-1"),
            }),
            epoch: Some("100".into()),
        },
        observed_from: from.into(),
        observed_until: until.into(),
        database_writable: Some(true),
    }
}

fn grant_entry(
    generation: &str,
    total_grant_kb: u64,
    grammar: &culprit_model::dialect::grammar::GrammarProfile,
) -> StatementGrantStatistics {
    StatementGrantStatistics {
        context: CachedStatementContext {
            identity: CachedStatementIdentity {
                twin: 0,
                plan_handle: format!("0x{}", "01".repeat(44)).into(),
                sql_handle: format!("0x{}", "02".repeat(20)).into(),
                statement_start_bytes: 0,
                statement_end_bytes: -1,
                created_without_offset: "2020-01-01T10:00:00.0030000".into(),
                plan_generation: generation.into(),
            },
            database_id: 7,
            query_hash: Some("0x0123456789ABCDEF".into()),
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            source_text_bytes: Some(Counter::new(16)),
            source_text_complete: true,
        },
        statement: DefinitionPayload::sql_with_grammar("SELECT 1", grammar),
        available_columns: vec!["total_grant_kb".into(), "total_used_grant_kb".into()],
        executions: Some(Counter::new(2)),
        last_execution_without_offset: Some("2020-01-01T10:01:00.0070000".into()),
        total_grant_kibibytes: Some(Counter::new(total_grant_kb)),
        total_used_kibibytes: Some(Counter::new(10)),
        last_grant_kibibytes: Some(Counter::new(12)),
        last_used_kibibytes: Some(Counter::new(8)),
        min_grant_kibibytes: Some(Counter::new(8)),
        min_used_kibibytes: Some(Counter::new(4)),
        max_grant_kibibytes: Some(Counter::new(12)),
        max_used_kibibytes: Some(Counter::new(8)),
        reset: ResetMarker::Unknown,
    }
}

#[test]
fn bind_statement_grants_preserves_incarnations_partial_coverage_and_distinct_captures() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let grammar = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar();
    let read = StatementGrantRead::from_selected(
        CaptureIdentity { observation_id: "grants-capture-1".into(), revision: None },
        grant_context("2020-01-01T06:02:00Z", "2020-01-01T06:02:01Z", true),
        Some(vec![grant_entry("1", 20, grammar), grant_entry("2", 9_007_199_254_740_993, grammar)]),
    )
    .unwrap();
    let snapshot = bind_statement_grants(read);
    assert!(snapshot.is_valid());
    assert!(snapshot.description.partition.is_qualified());
    assert_eq!(snapshot.observations.len(), 2);
    assert_ne!(
        snapshot.observations[0].context.identity.row_name().unwrap().into_text(),
        snapshot.observations[1].context.identity.row_name().unwrap().into_text()
    );
    assert_eq!(snapshot.observations[0].total_grant_kibibytes, Some(Counter::new(20)));
    assert_eq!(snapshot.observations[1].total_grant_kibibytes, Some(Counter::new(9_007_199_254_740_993)));
    let coverage = &snapshot.description.observation.snapshot().unwrap().sources[0];
    assert_eq!(coverage.state, SourceState::Partial);
    assert!(!coverage.complete_scope);

    // Equal native clocks with distinct capture identities remain distinct snapshots.
    let first = bind_statement_grants(
        StatementGrantRead::from_selected(
            CaptureIdentity { observation_id: "grants-equal-1".into(), revision: None },
            grant_context("2020-01-01T06:02:00Z", "2020-01-01T06:02:00Z", true),
            Some(vec![grant_entry("1", 20, grammar)]),
        )
        .unwrap(),
    );
    let second = bind_statement_grants(
        StatementGrantRead::from_selected(
            CaptureIdentity { observation_id: "grants-equal-2".into(), revision: None },
            grant_context("2020-01-01T06:02:00Z", "2020-01-01T06:02:00Z", true),
            Some(vec![grant_entry("1", 20, grammar)]),
        )
        .unwrap(),
    );
    assert_eq!(first.description, second.description);
    assert_eq!(first.observations, second.observations);
    assert_ne!(first.capture, second.capture);
    assert_ne!(first.key().unwrap(), second.key().unwrap());

    // Empty selected grant entries stay partial, never claiming an empty cache.
    let empty = bind_statement_grants(
        StatementGrantRead::from_selected(
            CaptureIdentity { observation_id: "grants-empty".into(), revision: None },
            grant_context("2020-01-01T06:02:00Z", "2020-01-01T06:02:01Z", true),
            Some(Vec::new()),
        )
        .unwrap(),
    );
    assert!(empty.is_valid());
    assert!(empty.observations.is_empty());
    let empty_coverage = &empty.description.observation.snapshot().unwrap().sources[0];
    assert_eq!(empty_coverage.state, SourceState::Partial);
    assert_eq!(empty_coverage.records, 0);
    assert!(!empty_coverage.complete_scope);

    // Missing member keeps a partial unqualified point.
    let unqualified = bind_statement_grants(
        StatementGrantRead::from_selected(
            CaptureIdentity { observation_id: "grants-unqualified".into(), revision: None },
            grant_context("2020-01-01T06:02:00Z", "2020-01-01T06:02:00Z", false),
            Some(vec![grant_entry("1", 20, grammar)]),
        )
        .unwrap(),
    );
    assert!(!unqualified.description.partition.is_qualified());
    assert_eq!(unqualified.observations.len(), 1);
    assert_eq!(unqualified.observations[0].total_grant_kibibytes, Some(Counter::new(20)));
    assert_eq!(unqualified.description.observation.snapshot().unwrap().sources[0].state, SourceState::Partial);
}
