mod instance;
use super::{Reader as HeldReader, *};
use crate::resources::test_support::replace;
use crate::value::Val;
use culprit_mssql_knowledge::activity::reads::held::fixture::metadata;
use culprit_mssql_knowledge::activity::reads::{census_scope::CensusScope, held::telemetry::participants::Census};

type CensusReader<R> = HeldReader<R, Census>;

fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded("mssql.activity", requested)
}

#[test]
fn baseline_budget_is_shared_by_native_and_frozen_owners_without_loosening_tighter_limits() {
    let bounded = bounded_budget(&CollectionBudget::default());
    assert_eq!(
        bounded.max_queries,
        culprit_mssql_knowledge::activity::reads::held::telemetry::participants::MAX_BASELINE_READER_QUERIES
            + crate::read::ReadSession::SESSION_SETUP_QUERIES
    );
    assert_eq!(bounded.max_snapshot_rows, 500);
    assert_eq!(bounded.page_rows, 500.min(CollectionBudget::default().page_rows));
    assert_eq!(bounded.statement_timeout_ms, 1_000);
    assert_eq!(bounded.total_timeout_ms, 15_000);
    bounded.validate().unwrap();
    let strict = CollectionBudget {
        max_queries: 2,
        max_snapshot_rows: 3,
        page_rows: 1,
        statement_timeout_ms: 500,
        total_timeout_ms: 1_000,
        ..CollectionBudget::default()
    };
    assert_eq!(bounded_budget(&strict), strict);
}

pub(super) async fn script(read: &CaptureRead, server: Server, shared: bool, lacks_memory_hint: bool) -> Captured {
    let (scope, basis) = if shared {
        (CensusScope::Instance(Box::new(super::instance(server).await.0)), 6)
    } else {
        (CensusScope::Database, 1)
    };
    let session = server.reports(&replace(&metadata(42), &[("scope_basis", Val::Int(basis))]));
    let mut session = server.answering(vec![(&["sys.dm_exec_sessions"], vec![session])]);
    session.lacks_memory_hint = lacks_memory_hint;
    let sources = |frame: &<Census as HeldRequest>::Frame| vec![frame.snapshot.coverage.source.clone()];
    capture(read, Census { scope, profile: None }, session, sources).await
}
