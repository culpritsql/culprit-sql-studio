use culprit_check_kit::test_support::{assert_reports, findings, severity};
use culprit_model::{ResetMarker, finding::Finding, workload::StatementOrigin};

use super::*;
use crate::plan_cache::runtime::{CachedStatementContext, CachedStatementIdentity};

/// What the server remembers about the memory of one cached statement.
fn remembered(sql: &str, runs: u64, granted_kb: u64, used_kb: u64) -> StatementGrantStatistics {
    StatementGrantStatistics {
        context: CachedStatementContext {
            identity: CachedStatementIdentity {
                twin: 0,
                plan_handle: "0x01".into(),
                sql_handle: "0x02".into(),
                statement_start_bytes: 0,
                statement_end_bytes: -1,
                created_without_offset: "2026-10-01T12:00:00".into(),
                plan_generation: "1".into(),
            },
            database_id: 7,
            query_hash: None,
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            source_text_bytes: None,
            source_text_complete: true,
        },
        statement: DefinitionPayload::sql_with_grammar(sql, culprit_mssql_portable::PROFILE.grammar()),
        available_columns: Vec::new(),
        executions: Some(Counter::new(runs)),
        last_execution_without_offset: None,
        total_grant_kibibytes: Some(Counter::new(runs * granted_kb)),
        total_used_kibibytes: Some(Counter::new(runs * used_kb)),
        last_grant_kibibytes: None,
        last_used_kibibytes: None,
        min_grant_kibibytes: None,
        min_used_kibibytes: None,
        max_grant_kibibytes: None,
        max_used_kibibytes: None,
        reset: ResetMarker::Unknown,
    }
}

/// A cached statement reserved this much memory a run, and used this much of it.
fn reserved(runs: u64, granted_kb: u64, used_kb: u64) -> Vec<Finding> {
    let fixture = crate::tests::healthy().admit();
    let row = remembered("SELECT total FROM app.orders ORDER BY total", runs, granted_kb, used_kb);
    let entry = RetainedEntry {
        snapshot_key: "read".into(),
        capture: &CaptureIdentity { observation_id: "read".into(), revision: None },
        entry_key: "orders".into(),
        entry_proof: culprit_model::Digest::sha256(b"orders").into(),
        grant: GrantEntry { row: &row, name: row.context.identity.row_name().unwrap() },
        qualified: true,
        state: SourceState::Collected,
        outcome: None,
    };
    findings(&fixture, &MemoryGrantDiagnosis(fixture.contributed(vec![entry])))
}

#[test]
fn a_statement_that_reserves_far_more_memory_than_it_uses_reports() {
    const MB: u64 = 1024;
    assert_reports("memory-grant:orders", Severity::Low, reserved(1_000, 2_048 * MB, MB));

    assert_eq!(severity(reserved(4, 50 * MB, 0)), None);
    assert_eq!(severity(reserved(5, 50 * MB, 0)), Some(Severity::Low));
    assert_eq!(severity(reserved(5, 50 * MB - 1, 0)), None);
    assert_eq!(severity(reserved(5, 100 * MB, 25 * MB)), Some(Severity::Low));
    assert_eq!(severity(reserved(5, 100 * MB, 25 * MB + 1)), None);
}

#[test]
fn only_a_shortened_statement_ends_with_an_ellipsis() {
    let title = |sql: &str| grant_words(&remembered(sql, 1, 1, 1), GrantUse::CountersUnavailable).title.render();
    let short = "SELECT total FROM app.orders ORDER BY total";
    assert!(title(short).contains(short) && !title(short).contains('…'));
    let long = format!("SELECT {} FROM app.orders", ["[a_column_with_a_name]"; 12].join(", "));
    assert!(title(&long).contains('…') && !title(&long).contains("app.orders"));
}
