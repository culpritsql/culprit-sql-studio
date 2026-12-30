//! What a login that only monitors gets from Query Store, next to what an administrator gets.

use super::{Captured, OwnedCaptures};
use crate::mssql::{MssqlFact, telemetry::*};
use culprit_core::{facts::EngineFact, telemetry::NativeDataset};
use culprit_model::{Result, coverage::SourceState};
use culprit_mssql::{
    dataset::MssqlDataset,
    query_store::definitions::{LOOKUP_RIGHT, OBJECT_LOOKUP, OBJECT_NAME},
    workload_advice::capture::{FORCED_PLANS, QUERY_HINTS, TUNING_OPTIONS, TUNING_RECOMMENDATIONS},
};
use culprit_mssql_provider::{
    MssqlProvider,
    native_test_support::{HeldRights, LimitedLogin, LoginChange, OwnedSourceFixture, RECORDED_PROCEDURE, finish_case},
};
use culprit_protocol::{CollectionStatus, query_definitions::QueryDefinition};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
use tokio_util::sync::CancellationToken;

async fn capture(
    provider: MssqlProvider,
    selection: CollectionSelection,
    cancellation: &CancellationToken,
) -> Result<Captured> {
    let mut originals = OwnedCaptures::new(provider)?;
    let captured = originals.capture(selection, cancellation).await?;
    originals.verify_retained(&captured).await?;
    Ok(captured)
}

fn snapshot(dataset: MssqlDataset) -> CollectionSelection {
    CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(dataset)))
}

/// The same read by an administrator and then by the login.
async fn by_both(
    fixture: &OwnedSourceFixture,
    login: &LimitedLogin<'_>,
    dataset: MssqlDataset,
    cancellation: &CancellationToken,
) -> Result<[Captured; 2]> {
    let administrator = capture(fixture.provider(), snapshot(dataset), cancellation).await?;
    Ok([administrator, capture(login.provider(), snapshot(dataset), cancellation).await?])
}

fn sources(captured: &Captured) -> BTreeMap<&str, (SourceState, bool)> {
    let sources = &captured.source().unwrap().observation.snapshot().unwrap().sources;
    sources.iter().map(|source| (source.source.as_ref(), (source.state, source.complete_scope))).collect()
}

/// Since SQL Server 2022, Query Store has the plans of every replica. The columns that the read asks for don't say on which
/// of them a plan is forced or recommended, so both answers are partial there, also without a row.
fn tuning_since_sql_server_2022() -> BTreeMap<&'static str, (SourceState, bool)> {
    BTreeMap::from([
        (TUNING_OPTIONS.name, (SourceState::Collected, true)),
        (TUNING_RECOMMENDATIONS.name, (SourceState::Partial, false)),
        (FORCED_PLANS.name, (SourceState::Partial, false)),
        (QUERY_HINTS.name, (SourceState::Empty, true)),
    ])
}

fn compiled(captured: &Captured) -> BTreeSet<&str> {
    let queries = captured.records.iter().map(|row| match &row.record {
        TelemetryRecord::Operational(culprit_core::Observation {
            body: culprit_core::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlQueryCompilation(query))),
            ..
        }) => query.identity.query_id.as_str(),
        other => panic!("the compiles of a query, not {other:?}"),
    });
    queries.collect()
}

/// SQL Server shows an object only to a login that may see its definition, and a view of its own to every login. The
/// read of tuning relies on the second: it asks for the views by name before it reads them.
#[tokio::test]
#[ignore = "requires the existing nonce-owned SQL Server16+ fixture and its restricted login"]
async fn a_login_that_only_monitors_reads_tuning_and_compilations_like_an_administrator() {
    let cancellation = CancellationToken::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let (expired, (seen, taken_back)) = finish_case(deadline, &cancellation, async {
        let fixture = OwnedSourceFixture::open("culprit-monitoring-login").await.expect("the owned SQL Server fixture");
        let login = fixture.limited_login().expect("the restricted login of the fixture");
        let seen = async {
            login.change(LoginChange::LetMonitor).await?;
            let held = login.held().await?;
            let compilations = by_both(&fixture, &login, MssqlDataset::QueryCompilation, &cancellation).await?;
            let tuning = by_both(&fixture, &login, MssqlDataset::Tuning, &cancellation).await?;
            Ok::<_, culprit_model::Error>((held, compilations, tuning))
        };
        let seen = seen.await;
        (seen, login.change(LoginChange::TakeBack).await)
    })
    .await;
    taken_back.expect("the login is as the fixture made it");
    assert!(!expired);

    let (held, [all, compilations], [by_administrator, tuning]) = seen.expect("the login reads both");
    assert_eq!(held, HeldRights::MONITORS);
    // An earlier version asked for VIEW DEFINITION. This login would have got nothing from it.
    let of_compilations = sources(&compilations);
    assert_eq!(of_compilations.len(), 1, "{of_compilations:?}");
    // It's partial if the server has more queries than one read keeps.
    let read = |(state, _): &(SourceState, bool)| matches!(state, SourceState::Collected | SourceState::Partial);
    assert!(of_compilations.values().all(read), "{of_compilations:?}");
    let (all, seen) = (compiled(&all), compiled(&compilations));
    assert!(!all.is_empty(), "Query Store recorded the statements that the fixture ran");
    assert!(seen.is_superset(&all), "the administrator sees {:?} too", all.difference(&seen));

    assert_eq!(sources(&by_administrator), tuning_since_sql_server_2022());
    assert_eq!(sources(&tuning), tuning_since_sql_server_2022());
    assert!(!tuning.records.is_empty(), "every database has options for its automatic tuning");
    assert_eq!(tuning.records.len(), by_administrator.records.len());
}

fn definitions(captured: &Captured) -> impl Iterator<Item = &QueryDefinition> {
    captured.records.iter().filter_map(|row| match &row.record {
        TelemetryRecord::QueryDefinition(definition) => Some(definition),
        _ => None,
    })
}

/// The same hour of Query Store as `administrator` has it. Only the name of the procedure is missing, and in its place
/// stands how to look it up.
pub(super) async fn reads_the_same_history(
    fixture: &OwnedSourceFixture,
    selection: CollectionSelection,
    administrator: &Captured,
    cancellation: &CancellationToken,
) -> Result<Captured> {
    let login = fixture.limited_login()?;
    login.change(LoginChange::LetMonitor).await?;
    let held = login.held().await;
    let captured = capture(login.provider(), selection, cancellation).await;
    login.change(LoginChange::TakeBack).await?;
    let captured = captured?;
    assert_eq!(held?, HeldRights::MONITORS);
    assert!(matches!(captured.manifest.status, CollectionStatus::Complete));

    let named = definitions(administrator)
        .find(|query| query.context.get(OBJECT_NAME).and_then(|name| name.shown()) == Some(RECORDED_PROCEDURE))
        .expect("the administrator has the name of the procedure");
    let hidden = definitions(&captured).find(|query| query.identity == named.identity).expect("the same statement");
    assert_eq!((&hidden.sql, hidden.context.get(OBJECT_NAME)), (&named.sql, None));
    let lookup = hidden.context[OBJECT_LOOKUP].shown().expect("a command");
    assert!(lookup.starts_with("SELECT OBJECT_NAME("), "{lookup}");
    assert_eq!(hidden.context[LOOKUP_RIGHT].shown(), Some("VIEW DEFINITION"));
    assert!(!named.context.contains_key(OBJECT_LOOKUP));
    Ok(captured)
}
