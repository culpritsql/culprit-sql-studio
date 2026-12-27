//! Composed SQL Server focused compiler-admission tests driven through the installed SQL Server binding.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql::activity::reads::held::fixture::details;
use culprit_mssql::request_work::compiler::{MAX_FOCUSED_COMPILER_GATEWAYS, focus::CompilerEvidence};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::focus::CompilationAdmissionMembership;

use super::*;
use culprit_core::facts::{EngineFact, MssqlFact};
use culprit_model::coverage::SourceState;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourceShutdown, TelemetryStream};
use std::collections::BTreeSet;

fn waiter_row() -> NativeRow {
    replace(
        &activity_metadata_row(42),
        &[
            ("wait_type", Val::Text("RESOURCE_SEMAPHORE_QUERY_COMPILE".into())),
            ("wait_ms", Val::Int(5_000)),
            ("wait_resource", Val::Null),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
        ],
    )
}

fn gateway_row(pool: i64, name: &str, waiting: i64) -> NativeRow {
    NativeRow::of(&[
        ("pool_id", Val::Int(pool)),
        ("name", Val::Text(name.into())),
        ("max_count", Val::Int(1)),
        ("active_count", Val::Int(1)),
        ("waiter_count", Val::Int(waiting)),
        ("threshold_factor", Val::Int(8)),
        ("threshold", Val::Int(9_007_199_254_740_993)),
        ("is_active", Val::Bool(true)),
    ])
}

fn replies(row: NativeRow, enrich: bool, changed_final: bool) -> Replies {
    replies_with(row, enrich.then(|| vec![gateway_row(2, "Big Gateway", 2)]), changed_final)
}

fn replies_with(row: NativeRow, gateways: Option<Vec<NativeRow>>, changed_final: bool) -> Replies {
    let mut replies = vec![Ok(vec![azure_platform()]), Ok(vec![database_context(5)]), Ok(vec![row])];
    if let Some(gateways) = gateways {
        replies.extend([Ok(vec![details(0, "SELECT * FROM dbo.orders WHERE id=42")]), Ok(gateways)]);
    }
    replies.push(Ok(vec![database_context(5)]));
    let last = if changed_final {
        replace(&database_context(5), &[("physical_incarnation", Val::Text("changed-completion-owner".into()))])
    } else {
        database_context(5)
    };
    replies.push(Ok(vec![last]));
    replies
}

async fn request() -> CollectionRequest {
    let (_, focus) = activity_focus(waiter_row(), "synthetic-compiler-parent", b"synthetic-compiler-parent").await;
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_request_snapshot(
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CompilerAdmission)),
            Box::new(focus),
        ),
        budget: CollectionBudget::default(),
    }
}

#[tokio::test]
async fn focused_source_binds_exact_question_raw_receipts_and_confirmed_completion() {
    let req = request().await;
    let (mut source, _) = source(replies(waiter_row(), true, false), &req, None);
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&req).is_ok());
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
    else {
        panic!()
    };
    assert_eq!(records.len(), 2);
    assert!(next_cursor.is_none());
    for record in records {
        export_roundtrip(&description, "synthetic-compiler-focus", record);
    }
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 7);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

/// The answer says only how many gateways there are. Each row has the name and the numbers of its own one.
#[tokio::test]
async fn every_gateway_of_many_resource_pools_is_found_again_and_none_twice_or_missing() {
    let gates = ["Big Gateway", "Medium Gateway", "Small Gateway"];
    let read = (0..MAX_FOCUSED_COMPILER_GATEWAYS as i64).map(|at| (1 + at / 3, gates[at as usize % 3], 100 + at));
    let read = read.collect::<Vec<_>>();
    let req = request().await;
    let rows = read.iter().map(|&(pool, name, waiting)| gateway_row(pool, name, waiting)).collect();
    let (mut source, _) = source(replies_with(waiter_row(), Some(rows), false), &req, None);
    let description = source.describe().await.unwrap();
    let (mut records, mut cursor) = (vec![], None);
    loop {
        let page = source.read_page(TelemetryStream::OperationalSamples, cursor.as_deref()).await.unwrap();
        let CollectionRead::Page { records: page, next_cursor } = page else { panic!("a full answer has room") };
        records.extend(page.into_iter().map(|record| match record {
            TelemetryRecord::Operational(row) => row,
            _ => panic!("operational"),
        }));
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let SourceObservation::Snapshot {
        scope: Some(EngineFact::Mssql(MssqlFact::FocusedCompilationAdmissionScope { result })),
        ..
    } = &description.observation
    else {
        panic!()
    };
    assert_eq!(result.gateways as usize, read.len());
    let named = records.iter().filter_map(|row| row.compiler_gateway_facts().ok()).map(|gateway| {
        let pool = gateway.resource_pool_id.parse::<i64>().unwrap();
        (pool, gateway.identity.id.as_str(), gateway.waiting_compilers as i64)
    });
    assert_eq!(named.collect::<BTreeSet<_>>(), read.iter().copied().collect());

    assert!(result.matches_observations(&records));
    let last = records.len() - 1;
    assert!(!result.matches_observations(&records[..last]), "one gateway is missing");
    let mut twice = records.clone();
    twice[last] = twice[1].clone();
    assert!(!result.matches_observations(&twice), "one gateway is there twice, and another one is missing");
    twice = records.clone();
    twice.push(records[1].clone());
    assert!(!result.matches_observations(&twice), "one gateway is there twice beside all the others");
}

#[tokio::test]
async fn a_final_owner_change_cannot_complete_and_a_generic_snapshot_cannot_replace_the_question() {
    let req = request().await;
    let (mut source, _) = source(replies(waiter_row(), true, true), &req, None);
    let description = source.describe().await.unwrap();
    let mut generic = req;
    generic.selection = CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
        MssqlDataset::CompilerAdmission,
    )));
    assert!(description.matches_request(&generic).is_err());
    source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Changed);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn an_absent_or_unverified_waiter_never_declares_an_unread_gateway_population_empty() {
    let req = request().await;
    for unverified in [false, true] {
        let row = if unverified {
            replace(&waiter_row(), &[("request_generation", Val::Text("2020-01-01T07:58:01".into()))])
        } else {
            replace(&waiter_row(), &[("wait_type", Val::Text("RESOURCE_SEMAPHORE".into()))])
        };
        let (mut source, _) = source(replies(row, false, false), &req, None);
        let description = source.describe().await.unwrap();
        let SourceObservation::Snapshot {
            snapshot,
            scope: Some(EngineFact::Mssql(MssqlFact::FocusedCompilationAdmissionScope { result })),
            ..
        } = &description.observation
        else {
            panic!()
        };
        assert_eq!(
            result.membership,
            if unverified {
                CompilationAdmissionMembership::Unverified
            } else {
                CompilationAdmissionMembership::NotObserved
            }
        );
        assert_eq!(snapshot.records, 0);
        assert_eq!(snapshot.sources[0].state, SourceState::Partial);
        assert!(!snapshot.sources[0].complete_scope, "no gateway query ran, so no gateway absence was established");
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::OperationalSamples, None).await.unwrap()
        else {
            panic!()
        };
        assert!(records.is_empty() && next_cursor.is_none());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(
            source.query_count(),
            5,
            "only platform, owner, original request and final owner proofs; no enrichment or gateway query"
        );
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
