use super::{
    ActivityObservation, MaintenanceClassification, MaintenanceClassificationIssue, StatementMaintenance,
    classify_maintenance_for_grammar,
};
use culprit_model::MAX_MAINTENANCE_STATEMENT_BYTES;
use culprit_model::MaintenanceKind;
use culprit_model::{
    ActivityKey, ActivityScopeBasis, NativeActivityIdentity,
    identity::NativeIdentity,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::ActivityBlockingStatus;

fn current(sql: &str) -> ActivityObservation {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    current_for_grammar(
        sql,
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
    )
}

fn current_for_grammar(sql: &str, grammar: &culprit_model::dialect::grammar::GrammarProfile) -> ActivityObservation {
    ActivityObservation {
        session_context: None,
        key: ActivityKey {
            session: NativeActivityIdentity { id: "57".into(), generation: "native-login".into() },
            request: Some(NativeActivityIdentity { id: "0".into(), generation: "native-request-start".into() }),
            transaction: None,
        },
        scope: ActivityScopeBasis::RequestDatabase,
        state: "running".into(),
        database: Some("db".into()),
        command: None,
        elapsed_ms: Some("1000".into()),
        last_request_age_ms: None,
        open_transactions: None,
        transaction_age_ms: None,
        session_counters: Default::default(),
        request_counters: Some(Default::default()),
        wait: None,
        query_hash: None,
        statement_identity: Some(NativeIdentity::new("native-current-statement")),
        client: None,
        statement: culprit_model::plan::DefinitionPayload::sql_with_grammar(sql, grammar),
        statement_maintenance: Some(StatementMaintenance::classify_for_grammar(sql, grammar)),
        blocking_status: ActivityBlockingStatus::Known,
        waiting_on_lock: None,
        idle: false,
    }
}

#[test]
fn scoped_maintenance_classification_matches_saved_for_each_engine() {
    let answers = [
        "OtherStatement",
        "Maintenance { kind: IndexRebuild }",
        "Maintenance { kind: Statistics }",
        "Unresolved { reason: InvalidStatement }",
    ];
    let mut expected = [0, 1, 0, 2, 0, 0, 2, 0, 0, 3, 0, 0, 2, 0, 0, 0, 0, 0].into_iter().map(|index| answers[index]);
    for engine in culprit_portable_roster::builtin_roster().engines() {
        for sql in ["ANALYZE orders", "ALTER INDEX orders_ix ON dbo.orders REBUILD", "SELECT id FROM orders"] {
            let observation = current_for_grammar(sql, engine.grammar());
            assert_eq!(
                format!("{:?}", classify_maintenance_for_grammar(engine.grammar(), &observation)),
                expected.next().unwrap()
            );
        }
    }
    assert!(expected.next().is_none());
}

#[test]
fn a_guarded_current_statement_can_identify_a_rebuild_without_a_progress_or_lock_owner_claim() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let row = current("ALTER INDEX ix ON dbo.orders REBUILD");
    assert_eq!(
        crate::maintenance::classify_maintenance_for_grammar(
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
            &row
        ),
        MaintenanceClassification::Maintenance { kind: MaintenanceKind::IndexRebuild }
    );
    assert!(row.wait.is_none());
}

#[test]
fn native_command_labels_cannot_replace_missing_current_statement_or_change_observed_sql() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql_grammar = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar();
    let mut row = current("SELECT id FROM dbo.orders");
    row.command = Some("ALTER INDEX REORGANIZE".into());
    assert_eq!(
        crate::maintenance::classify_maintenance_for_grammar(mssql_grammar, &row),
        MaintenanceClassification::OtherStatement
    );
    row.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    assert_eq!(
        crate::maintenance::classify_maintenance_for_grammar(mssql_grammar, &row),
        MaintenanceClassification::Unresolved { reason: MaintenanceClassificationIssue::StatementUnavailable }
    );
}

#[test]
fn idle_previous_or_unidentified_statements_do_not_become_current_maintenance() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql_grammar = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar();
    let mut row = current("ALTER INDEX ix ON dbo.orders REBUILD");
    row.statement_identity = None;
    assert_eq!(
        crate::maintenance::classify_maintenance_for_grammar(mssql_grammar, &row),
        MaintenanceClassification::Unresolved { reason: MaintenanceClassificationIssue::StatementIdentityUnavailable }
    );
    row.key.request = None;
    row.request_counters = None;
    row.idle = true;
    assert!(row.is_valid());
    assert_eq!(
        crate::maintenance::classify_maintenance_for_grammar(mssql_grammar, &row),
        MaintenanceClassification::Unresolved { reason: MaintenanceClassificationIssue::NoCurrentRequest }
    );
}

#[test]
fn invalid_or_oversized_native_payloads_are_unresolved_instead_of_known_non_maintenance() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql_grammar = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar();
    let mut row = current("ALTER INDEX ix ON dbo.orders REBUILD (");
    assert_eq!(
        crate::maintenance::classify_maintenance_for_grammar(mssql_grammar, &row),
        MaintenanceClassification::Unresolved { reason: MaintenanceClassificationIssue::InvalidStatement }
    );
    row = current(&format!("{}ALTER INDEX ix ON dbo.orders REBUILD", " ".repeat(MAX_MAINTENANCE_STATEMENT_BYTES)));
    assert!(row.statement.is_valid());
    assert_eq!(
        crate::maintenance::classify_maintenance_for_grammar(mssql_grammar, &row),
        MaintenanceClassification::Unresolved { reason: MaintenanceClassificationIssue::StatementTooLarge }
    );
    row.statement =
        culprit_model::plan::DefinitionPayload::sql_with_grammar("ALTER INDEX ix ON dbo.orders REBUILD", mssql_grammar);
    let DefinitionPayload::Available { sha256, .. } = &mut row.statement else { unreachable!() };
    *sha256 = culprit_model::Digest::sha256(b"foreign native body");
    assert_eq!(
        crate::maintenance::classify_maintenance_for_grammar(mssql_grammar, &row),
        MaintenanceClassification::Unresolved { reason: MaintenanceClassificationIssue::InvalidObservation }
    );
}

#[test]
fn absent_typed_maintenance_fact_never_falls_back_to_sql_text() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql_grammar = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar();
    let mut row = current("ALTER INDEX ix ON dbo.orders REBUILD");
    row.statement = DefinitionPayload::from_redacted_text("ALTER INDEX ix ON dbo.orders REBUILD".into());
    row.statement_maintenance = None;
    assert_eq!(
        crate::maintenance::classify_maintenance_for_grammar(mssql_grammar, &row),
        MaintenanceClassification::Unresolved { reason: MaintenanceClassificationIssue::StatementUnavailable }
    );
}
