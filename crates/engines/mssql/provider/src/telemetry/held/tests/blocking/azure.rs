use super::*;
use crate::resources::test_support::{FakeRead, replace};
use crate::telemetry::scripted_profile::builtin;
use crate::value::{Rec, Val};
use culprit_model::identity::FocusedRequestBinding;
use culprit_mssql_knowledge::activity::reads::held::blocking::fixture::owner;
use culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row;
use culprit_mssql_knowledge::activity::reads::held::fixture::{details, metadata};
use culprit_mssql_knowledge::query_store::reads::history::fixture::pressure;

fn azure_platform() -> Rec {
    crate::instance::test_support::azure_metadata()
}

fn participants() -> Vec<Rec> {
    let owner = replace(
        &owner(),
        &[
            ("edition", Val::Int(5)),
            ("major", Val::Int(12)),
            ("replica_id", Val::Text("91487244-730d-4b83-8e49-d482241c7288".into())),
        ],
    );
    vec![metadata(42), owner]
}

async fn capture(authority: Rec, load: Rec, after: Rec) -> (Result<BlockingRead>, ActivityReader<FakeRead>) {
    let (lookup, context) =
        from_census(vec![Ok(vec![azure_platform()]), Ok(vec![row(5)]), Ok(participants()), Ok(vec![row(5)])]).await;
    let approval = builtin(context.target, context.partition, context.database_writable, || true);
    let io = FakeRead::new(vec![
        Ok(vec![azure_platform()]),
        Ok(vec![authority]),
        Ok(vec![load]),
        Ok(participants()),
        Ok(vec![details(42, "SELECT 42")]),
        Ok(vec![culprit_mssql_knowledge::activity::reads::held::page_targets::fixture::participant(0, &metadata(42))]),
        Ok(vec![after]),
    ])
    .with_generation(1);
    let mut held = ActivityReader::new(
        io,
        ReadOptions { budget: bounded_budget(&CollectionBudget::default()), identity: IdentityDetail::Endpoint },
        "fixture.invalid".into(),
        1433,
    );
    let outcome = held.capture_focused_blocking_with_profile(&lookup, Some(&approval.binding())).await;
    assert_eq!(held.close().await, SourceShutdown::Quiescent);
    (outcome, held)
}

#[tokio::test]
async fn verified_hyperscale_waiter_uses_only_database_participants_under_pressure_admission() {
    let (outcome, held) = capture(row(5), pressure(), row(5)).await;
    let read = outcome.unwrap();
    assert_eq!(read.outcome.binding, FocusedRequestBinding::Matched);
    assert_eq!(read.frame.rows.len(), 2);
    assert_eq!(held.query_count(), 7);
    let calls = &held.session().calls;
    assert!(calls[2].sql.contains("sys.dm_db_resource_stats"));
    assert!(calls.iter().all(|c| !c.sql.contains("dm_tran_locks") && !c.sql.contains("@output_cohort")));
}

#[tokio::test]
async fn pressure_or_different_native_owner_withholds_the_investigation() {
    let high = replace(&pressure(), &[("avg_cpu_percent", Val::Float(99.0))]);
    let moved = replace(&row(5), &[("local_started_ticks", Val::Int(101))]);
    let hidden = replace(&row(5), &[("database_wide", Val::Int(0))]);
    for (before, load, after, limit) in [
        (row(5), high, row(5), 3),
        (moved.clone(), pressure(), row(5), 2),
        (hidden, pressure(), row(5), 2),
        (row(5), pressure(), moved, 7),
    ] {
        let (outcome, held) = capture(before, load, after).await;
        let error = outcome.err().expect("unverified investigation");
        if limit == 3 {
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::Pressure);
        }
        assert!(held.query_count() <= limit);
    }
}
