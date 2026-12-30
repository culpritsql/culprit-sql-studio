//! Archive assertions for installed SQL Server state readers.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql::resources::performance::{self, validate_database_performance_identity};

use culprit_mssql::dataset::MssqlDataset;

use super::{Captured, OwnedCaptures};
use crate::mssql::telemetry::*;
use culprit_model::{MeasurementScope, Result, coverage::SourceState};
use culprit_mssql::catalog::settings::SettingsCatalog;
use culprit_mssql_provider::native_test_support::{
    HeldRights, LimitedLogin, LoginChange, OwnedSourceFixture, finish_case, receipt_directory, save_cost_receipt,
};
use culprit_protocol::{CollectionBudget, SourceShutdown};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

mod files;
mod numa_nodes;
mod process_cpu;
mod shared;
mod suspect_pages;

#[tokio::test]
#[ignore = "requires the existing nonce-owned boxed SQL Server fixture; source cost remains unqualified"]
async fn owned_boxed_settings_use_the_actual_factory_and_same_native_decoder_through_sealed_outbox() {
    let cancellation = CancellationToken::new();
    let (expired, fixture) = finish_case(
        tokio::time::Instant::now() + Duration::from_secs(10),
        &cancellation,
        OwnedSourceFixture::open("culprit-local-settings"),
    )
    .await;
    let fixture = fixture.expect("existing nonce-owned SQL endpoint admission");
    assert!(!expired);
    let mut originals = OwnedCaptures::new(fixture.provider()).unwrap();
    let (expired,outcome)=finish_case(tokio::time::Instant::now()+Duration::from_secs(20),&cancellation,async {
        let captured = originals
            .capture(
                CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
                &cancellation,
            )
            .await?;
        let source=captured.source()?;let context=source.snapshot_read_context()?;
        assert!(context.has_qualified_local_owner());assert!(source.target.database().unwrap().incarnation.is_none());
        assert_eq!(source.target.database().unwrap().database,fixture.database());
        let sources=&source.observation.snapshot().unwrap().sources;
        assert_eq!(sources.len(),4);
        for kind in [SettingsCatalog::Database, SettingsCatalog::Scoped, SettingsCatalog::Server, SettingsCatalog::QueryStore] {
            let coverage=sources.iter().find(|source|source.source==kind.source()).unwrap();
            assert_eq!(coverage.state,SourceState::Collected,"{coverage:?}");assert!(coverage.complete_scope&&coverage.records>0);
        }
        let mut server=0;let mut database=0;let mut query_store=Vec::new();
        for (index,row) in captured.records.iter().enumerate(){
            captured.reference(index)?.validate_canonical_record(source,&row.record)?;
            assert_eq!(serde_json::from_slice::<ExportedRecord>(&serde_json::to_vec(row).unwrap()).unwrap(),*row);
            let TelemetryRecord::Setting(value)=&row.record else{panic!("native Setting observations only")};
            assert!(value.is_valid());assert!(!value.name.contains("culprit_settings_frame"));
            if value.namespace=="sys.configurations" {assert_eq!(value.scope,MeasurementScope::Server);assert!(value.value_in_use.is_some());server+=1;}
            else {
                assert_eq!(value.scope,MeasurementScope::Database);database+=1;
                if value.namespace==SettingsCatalog::QueryStore.namespace(){query_store.push(value);}
            }
        }
        assert_eq!(query_store.len(),culprit_mssql::query_store::options::fields().count());
        for (name,nature) in culprit_mssql::query_store::options::fields(){
            let value=query_store.iter().find(|value|value.name==name).expect("declared native Query Store option alias");
            assert_eq!(value.nature,nature.into());assert_eq!(value.scope,MeasurementScope::Database);
            assert_eq!(value.default_value,None);assert_eq!(value.native_is_default,None);
            if matches!(name,"desired_state"|"desired_state_desc"|"actual_state"|"actual_state_desc"|"readonly_reason"|"current_storage_size_mb"|"max_storage_size_mb"){
                assert!(value.value.is_some(),"live Query Store option {name} must carry a value");
            }
        }
        assert_eq!(server,4);assert!(database>0);assert!(captured.manifest.source_queries<=culprit_mssql::catalog::settings::bounded_budget(&CollectionBudget::upper_limits()).max_queries);
        originals.verify_retained(&captured).await?;
        assert_eq!(fixture.source_shutdown(),SourceShutdown::Quiescent);
        eprintln!("owned boxed Settings: original_source_queries={}, server_settings={}, database_settings={}; cost_qualified=false",captured.manifest.source_queries,server,database);
        Ok::<(),culprit_model::error::Error>(())
    }).await;
    outcome.expect("the actual native local Settings profile must qualify every expected family");
    assert!(!expired);
}

#[tokio::test]
#[ignore = "requires the existing nonce-owned SQL Server16+ fixture; selected counter source cost remains unqualified"]
async fn owned_selected_database_performance_counters_use_the_real_factory_and_sealed_original_outbox() {
    let cancellation = CancellationToken::new();
    let (expired, fixture) = finish_case(
        tokio::time::Instant::now() + Duration::from_secs(10),
        &cancellation,
        OwnedSourceFixture::open("culprit-database-counters"),
    )
    .await;
    let fixture = fixture.expect("existing positively nonce-owned SQL fixture admission");
    assert!(!expired);
    let mut originals = OwnedCaptures::new(fixture.provider()).unwrap();
    let (expired, outcome) = finish_case(
        tokio::time::Instant::now() + Duration::from_secs(20),
        &cancellation,
        async {
            let captured = originals
                .capture(
                    CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::DatabasePerformanceCounters))),
                    &cancellation,
                    )
                .await?;
            save_cost_receipt(
                &receipt_directory(),
                "database-performance-counters-original",
                &serde_json::json!({
                    "manifest": captured.manifest,
                    "original_records": captured.records,
                    "capture_export_ms": captured.capture_export_ms,
                    "native_cost_approved": false,
                }),
            )?;
            let source = captured.source()?;
            let context = performance::recorded_read(source).map(|read| read.into_context())?;
            assert_eq!(context.target.database().unwrap().database, fixture.database());
            assert!(context.target.database().unwrap().incarnation.is_none());
            assert_eq!(context.database_writable, Some(true));
            let SourceObservation::Snapshot {
                snapshot,
                scope:
                    Some(culprit_core::facts::EngineFact::Mssql(
                        crate::mssql::MssqlFact::DatabasePerformanceCountersScope { native_database, .. },
                    )),
                ..
            } = &source.observation
            else {
                panic!("native selected population header")
            };
            assert!(validate_database_performance_identity(native_database));
            assert_eq!(snapshot.records, 1);
            assert_eq!(snapshot.sources.len(), 1);
            assert_eq!(snapshot.sources[0].state, SourceState::Collected);
            assert!(snapshot.sources[0].complete_scope);
            assert_eq!(captured.records.len(), 1);
            let record = &captured.records[0].record;
            captured.reference(0)?.validate_canonical_record(source, record)?;
            let TelemetryRecord::Operational(culprit_core::Observation { body: culprit_core::ObservationBody::CounterSet(set), .. }) =
                record
            else {
                panic!("original native counters")
            };
            assert_eq!(&set.identity, native_database.as_ref());
            assert_eq!(set.counters.len(), 3);
            assert_eq!(set.scope, MeasurementScope::Database);
            assert!(set.counters.iter().all(|counter| {
                counter.native_instance.as_deref() == Some(fixture.database())
                    && counter.reset == culprit_model::time::ResetMarker::Unknown
                    && counter.value.integer().is_some()
            }));
            assert!(set.ratios.is_empty());
            assert!(
                captured.manifest.source_queries
                    <= captured.manifest.request.budget.max_queries
            );
            originals.verify_retained(&captured).await?;
            assert_eq!(fixture.source_shutdown(), SourceShutdown::Quiescent);
            eprintln!(
                "owned database counters: original_source_queries={}, native_counter_rows=3, original_retained=true, cost_qualified=false",
                captured.manifest.source_queries,
            );
            Ok::<(), culprit_model::error::Error>(())
        },
    )
    .await;
    outcome.expect("all three genuine selected database native counters must be captured");
    assert!(!expired);
}

/// What this login gets, read as the collector reads it.
async fn counters_seen_by(
    login: &LimitedLogin<'_>,
    cancellation: &CancellationToken,
) -> Result<(HeldRights, Captured)> {
    let held = login.held().await?;
    let mut originals = OwnedCaptures::new(login.provider())?;
    let counters = SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::DatabasePerformanceCounters));
    let captured = originals.capture(CollectionSelection::plain_snapshot(counters), cancellation).await?;
    originals.verify_retained(&captured).await?;
    Ok((held, captured))
}

#[tokio::test]
#[ignore = "requires the existing nonce-owned SQL Server16+ fixture and its restricted login"]
async fn a_login_that_only_monitors_reads_the_counters_of_its_database_and_learns_which_right_it_lacks() {
    let cancellation = CancellationToken::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(40);
    let (expired, (seen, hidden, taken_back)) = finish_case(deadline, &cancellation, async {
        let fixture = OwnedSourceFixture::open("culprit-limited-counters").await.expect("the owned SQL Server fixture");
        let login = fixture.limited_login().expect("the restricted login of the fixture");
        let seen = async {
            login.change(LoginChange::LetMonitor).await?;
            counters_seen_by(&login, &cancellation).await
        };
        let seen = seen.await;
        let hidden = async {
            login.change(LoginChange::HideDatabaseNames).await?;
            counters_seen_by(&login, &cancellation).await
        };
        let hidden = hidden.await;
        (seen, hidden, login.change(LoginChange::TakeBack).await)
    })
    .await;
    taken_back.expect("the login is as the fixture made it");
    assert!(!expired);

    let (held, captured) = seen.expect("a login that only monitors reads the counters");
    // An earlier version of the statement asked for ALTER ANY DATABASE. This login would have got nothing from it.
    let monitors =
        HeldRights { server_state: true, database_names: true, changes_databases: false, administrator: false };
    assert_eq!(held, monitors);
    let coverage = &captured.source().unwrap().observation.snapshot().unwrap().sources[0];
    assert_eq!((coverage.state, coverage.complete_scope, coverage.records), (SourceState::Collected, true, 1));
    let [row] = captured.records.as_slice() else { panic!("one set of counters") };
    let TelemetryRecord::Operational(culprit_core::Observation {
        body: culprit_core::ObservationBody::CounterSet(set),
        ..
    }) = &row.record
    else {
        panic!("the counters of the database")
    };
    assert_eq!(set.counters.len(), 3);
    assert!(set.counters.iter().all(|counter| counter.value.integer().is_some()));

    let (held, captured) = hidden.expect("without the names only the counters are missing, not the whole read");
    assert_eq!(held, HeldRights { database_names: false, ..monitors });
    assert!(captured.records.is_empty());
    let coverage = &captured.source().unwrap().observation.snapshot().unwrap().sources[0];
    assert_eq!((coverage.state, coverage.complete_scope), (SourceState::Unavailable, false));
    let missing = coverage.missing_rows_message().expect("the gap says why it's there").render();
    assert!(missing.contains("VIEW ANY DATABASE"), "{missing}");
}
