//! What a finding is about arrives in the warehouse: the tables of a deadlock and the cached plan of a memory grant.

use culprit_core::{Check, Finding, SnapshotDraft};
use culprit_model::finding::{CheckInfo, OriginalRow};
use culprit_model::plan::deadlock::{DeadlockGroup, DeadlockPattern};
use culprit_mssql_portable::reports::statements::CachedStatementIdentity;

use super::super::operational_tests::{self, complete_deadlock_history};
use super::*;

#[tokio::test]
async fn a_deadlock_arrives_with_its_tables_and_without_the_values_of_its_statements() {
    // No warehouse table keeps the graphs, so the collector analyzes them before it publishes.
    let history = complete_deadlock_history("2020-01-01T11:56:00Z");
    let output = operational_tests::policy()
        .analyze_originals(&[&history.projection()], RECORDED_AT, &display(), vec![])
        .unwrap();
    let arrived = published(history.source(), output).await;
    let group = arrived.iter().find_map(|row| row.finding.facts.deadlock_group.as_ref()).unwrap();
    assert_eq!(*group, DeadlockGroup { pattern: DeadlockPattern::KeyLookup, objects: vec!["dbo.Orders".into()] });
    let wire = serde_json::to_string(&arrived).unwrap();
    assert!(!wire.contains("PAID"), "the graph's UPDATE sets this value");
}

/// No saved capture gives a finding about a memory grant yet, so this check makes one.
struct GrantFinding(OriginalRow);

impl Check for GrantFinding {
    fn info_in(&self, engines: culprit_model::CheckEngines<'_>) -> CheckInfo {
        CaptureFinding { too_large: false }.info_in(engines)
    }

    fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
        CaptureFinding { too_large: false }.responsible()
    }

    fn run_in(
        &self,
        snapshot: &SnapshotDraft,
        engine: culprit_model::engine_access::EngineAccess,
        plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<Finding> {
        let mut findings = CaptureFinding { too_large: false }.run_in(snapshot, engine, plans);
        findings[0].summary = "Its statement is `SELECT 1 WHERE note = 'fixture-private-literal'`.".into();
        findings[0].facts.original_row = Some(Box::new(self.0.clone()));
        findings
    }
}

#[tokio::test]
async fn a_memory_grant_arrives_with_its_keys_and_handles_and_without_the_values_of_its_statement() {
    let statement = CachedStatementIdentity {
        twin: 0,
        plan_handle: "0x0102".into(),
        sql_handle: "0x0304".into(),
        statement_start_bytes: 0,
        statement_end_bytes: -1,
        created_without_offset: "2020-01-01T11:00:00.003".into(),
        plan_generation: "1".into(),
    };
    let row = OriginalRow {
        engine: culprit_mssql_portable::ID,
        source: culprit_model::SourceId::from_static(culprit_mssql::read_sources::activity::STATEMENT_GRANTS.id),
        capture: culprit_model::CaptureIdentity {
            observation_id: "grant-read".into(),
            revision: Some(culprit_model::CaptureRevision {
                outbox_id: "outbox".into(),
                owner_epoch: "1".into(),
                sequence: "2".into(),
            }),
        },
        named_by: statement.columns(),
        snapshot_key: "grant-read-key".into(),
        observation_key: "grant-row-key".into(),
    };
    let pipeline = culprit_core::analysis::Pipeline::builtin().with_check_in(
        Arc::new(GrantFinding(row.clone())),
        culprit_model::CheckEngines::Admitted(crate::fixture_admission::fixture_roster()),
    );
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let policy = ChecksSynthesizer::new_in(Arc::new(pipeline), "warehouse-grant-rules-1", roster).unwrap();
    let (source, rows) = recorded_hour();
    let capture = ReadOnlyFixture::capture_selected(source, rows, 303, "2020-01-01T12:00:00Z", QUERY_FAMILIES).await;
    let arrived = arrived(&capture, &policy).await;
    let kept = arrived.iter().find_map(|row| row.finding.facts.original_row.as_deref());
    assert_eq!(kept, Some(&row));
    assert!(!serde_json::to_string(&arrived).unwrap().contains("fixture-private-literal"));
}
