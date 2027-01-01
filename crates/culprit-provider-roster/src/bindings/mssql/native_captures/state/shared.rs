//! Real shared-state capture uses the owned loopback fixture through the installed binding.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql::resources::{
    instance::INSTANCE_RESOURCES_SOURCE,
    memory_clerks::memory_clerk_candidate,
    performance::{MssqlResourceGovernorCounterSet, resource_governor_counter_set},
    processor::MssqlProcessCpuPoint,
    schedulers::scheduler_candidate,
    space::StoragePopulation,
    tempdb_metadata_memory::{
        MAX_MSSQL_TEMPDB_METADATA_CONSUMERS, MSSQL_TEMPDB_METADATA_FEATURE_KIND, TempdbMetadataConsumer,
        TempdbMetadataFeature,
    },
};

use culprit_mssql::dataset::MssqlDataset;

use culprit_mssql_portable::reports::performance::MssqlResourceGovernorCounterKind;

use super::super::MssqlBinding;
use crate::mssql::recipes::tests::in_any_order;
use crate::mssql::telemetry::*;
use crate::{ScanSource, TelemetryProvider, TelemetryRequest};
use culprit_core::source_id;
use culprit_model::{
    CaptureIdentity,
    identity::{SharedResourceIdentity, SharedResourceKind},
    native_counters::{CounterNature, CounterRatioKind, CounterUnit},
};
use culprit_model::{MeasurementScope, coverage::SourceState, snapshot_options::SnapshotOptions};
use culprit_mssql_provider::native_test_support::OwnedSourceFixture;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, CollectionTarget, ResourceDiscoveryRequest, SourceShutdown, TelemetryStream,
};
use std::collections::BTreeSet;

async fn instance(provider: &MssqlBinding) -> SharedResourceIdentity {
    let resources = provider
        .telemetry_resources(&ResourceDiscoveryRequest {
            kind: SharedResourceKind::Instance,
            budget: CollectionBudget::default(),
        })
        .await
        .unwrap();
    assert_eq!(resources.len(), 1);
    assert_eq!(
        in_any_order(resources[0].collections.clone()),
        in_any_order(vec![
            TelemetryCollection::Snapshot(SnapshotDataset::Jobs),
            TelemetryCollection::DeadlockHistory,
            TelemetryCollection::Activity,
            TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets))),
            TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
                MssqlDataset::CurrentRequestMemory,
            ))),
            TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ProcessCpu))),
            TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::NumaNodes))),
            TelemetryCollection::Snapshot(SnapshotDataset::Operational),
            TelemetryCollection::Snapshot(SnapshotDataset::NativeFailures),
            TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters))),
        ])
    );
    assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
    resources[0].identity.clone()
}

#[tokio::test]
#[ignore = "requires the owned loopback SQL Server provider fixture"]
async fn shared_instance_capture_and_scan_use_the_same_native_memory_and_scheduler_facts() {
    let roster = culprit_portable_roster::builtin_roster();
    let fixture = OwnedSourceFixture::open("culprit").await.unwrap();
    let master = MssqlBinding::bind(fixture.master_provider());
    let member = MssqlBinding::bind(fixture.provider());
    let identity = instance(&master).await;
    assert_eq!(identity, instance(&member).await, "the member database is a route, not the shared owner");
    // This independent fixture oracle is outside source accounting. Enabling the feature requires a restart,
    // so its native value remains fixed throughout the original process-qualified source acquisition.
    let expected_metadata_enabled = fixture.tempdb_metadata_memory_optimized().await.unwrap();
    assert!(
        expected_metadata_enabled.is_some(),
        "the owned supported SQL instance must expose its native feature state"
    );

    let request = CollectionRequest {
        subject: CollectionSubject::Shared { resource: identity.clone() },
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget {
            page_rows: 7,
            statement_timeout_ms: 30_000,
            total_timeout_ms: 120_000,
            ..Default::default()
        },
    };
    let mut source = member.telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    let description = source.describe().await.unwrap();
    assert_eq!(description.target, CollectionTarget::Shared(identity));
    let snapshot = description.observation.snapshot().unwrap();
    let expected_sources = BTreeSet::from([
        source_id::TEMP_CAPACITY,
        source_id::LOG_CAPACITY,
        culprit_mssql::read_sources::resources::MEMORY_CLERKS.id,
        culprit_mssql::read_sources::resources::TEMPDB_METADATA_MEMORY.id,
        culprit_mssql::read_sources::resources::INSTANCE_RESOURCES.id,
        culprit_mssql::read_sources::resources::SCHEDULERS.id,
        culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id,
        culprit_mssql::resources::processor::PROCESSOR_TOPOLOGY_SOURCE,
        culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id,
    ]);
    assert_eq!(snapshot.sources.len(), expected_sources.len(), "each registered family appears once");
    assert_eq!(snapshot.sources.iter().map(|source| source.source.as_str()).collect::<BTreeSet<_>>(), expected_sources);
    for name in [
        culprit_mssql::read_sources::resources::MEMORY_CLERKS.id,
        culprit_mssql::read_sources::resources::SCHEDULERS.id,
        source_id::LOG_CAPACITY,
    ] {
        let coverage = snapshot.sources.iter().find(|source| source.source == name).unwrap();
        assert_eq!(coverage.state, SourceState::Collected, "{coverage:?}");
        assert!(coverage.complete_scope && coverage.records > 0);
    }
    let metadata = snapshot
        .sources
        .iter()
        .find(|source| source.source == culprit_mssql::read_sources::resources::TEMPDB_METADATA_MEMORY.id)
        .unwrap();
    let metadata_limit = (MAX_MSSQL_TEMPDB_METADATA_CONSUMERS + 1) as u32;
    assert!(matches!(metadata.state, SourceState::Collected | SourceState::Partial), "{metadata:?}");
    assert!((1..=metadata_limit).contains(&metadata.records));
    assert_eq!(metadata.complete_scope, metadata.state == SourceState::Collected);
    assert_eq!((metadata.error_code, metadata.stopped), (None, None));
    if metadata.state == SourceState::Partial {
        assert_eq!(metadata.records, metadata_limit, "one feature plus the bounded consumer prefix, no overflow row");
    }

    let capture = CaptureIdentity { observation_id: "owned-shared-native".into(), revision: None };
    let mut counter_sources = BTreeSet::new();
    let mut instance_points = 0;
    let mut process_cpu_points = 0;
    let mut common_counter_points = 0;
    let mut native_governor_kinds = BTreeSet::new();
    let mut tempdb_log_points = 0;
    let mut tempdb_data_points = 0;
    let mut tempdb_metadata_features = 0;
    let mut tempdb_metadata_consumers = 0;
    let context = description.snapshot_read_context().unwrap();
    let mut cursor = None;
    let mut records = 0;
    loop {
        let CollectionRead::Page { records: page, next_cursor } =
            source.read_page(TelemetryStream::OperationalSamples, cursor.as_deref()).await.unwrap()
        else {
            panic!("owned native capture must not silently truncate a shared resource");
        };
        records += page.len();
        for record in page {
            let row = ExportedRecord::new_in(
                &description,
                &capture,
                record,
                roster.require(&description.target.engine()).unwrap(),
            )
            .unwrap();
            if let TelemetryRecord::Operational(culprit_core::Observation { source, body: fact, .. }) = row.record {
                match fact {
                    culprit_core::ObservationBody::CounterSet(set) => {
                        assert_eq!(set.scope, MeasurementScope::Server);
                        assert!(set.is_valid());
                        if source == culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id
                            && resource_governor_counter_set(&set)
                        {
                            let metadata = MssqlResourceGovernorCounterSet::from_sample(&set).unwrap().context();
                            assert!(
                                metadata.native_pool_id.is_some(),
                                "the owned native pool identity must be measured"
                            );
                            if metadata.kind == MssqlResourceGovernorCounterKind::WorkloadGroup {
                                assert!(
                                    metadata.native_group_id.is_some(),
                                    "the owned native group identity must be measured"
                                );
                            }
                            assert!(
                                set.counters
                                    .iter()
                                    .all(|counter| counter.reset == culprit_model::time::ResetMarker::Unknown)
                            );
                            native_governor_kinds.insert(metadata.kind);
                        }
                        if source == culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id
                            && !resource_governor_counter_set(&set)
                        {
                            let profile = &culprit_mssql::resources::performance::PROFILE;
                            profile.validate(&set).unwrap();
                            assert!(profile.common_requested(&set), "the real investigation reader must select Common");
                            for name in [
                                "Free Space in tempdb (KB)",
                                "Page reads/sec",
                                "Buffer cache hit ratio",
                                "Buffer cache hit ratio base",
                            ] {
                                let counter = set
                                    .counters
                                    .iter()
                                    .find(|counter| counter.native_name == name)
                                    .unwrap_or_else(|| panic!("native Common input missing: {name}"));
                                assert_ne!(counter.nature, CounterNature::Unknown, "native type must qualify {name}");
                                assert_ne!(counter.unit, CounterUnit::Unknown, "native units must qualify {name}");
                            }
                            let ratio =
                                set.ratios.iter().find(|ratio| ratio.kind == CounterRatioKind::BufferCacheHit).unwrap();
                            assert!(
                                ratio.numerator.is_some() && ratio.base.is_some(),
                                "actual same-read base must be captured"
                            );
                            if ratio.issues(&set).is_empty() {
                                assert!(ratio.percent(&set).is_some());
                            } else {
                                assert!(ratio.percent(&set).is_none());
                            }
                            common_counter_points += 1;
                        }
                        if source == culprit_mssql::resources::processor::PROCESSOR_TOPOLOGY_SOURCE {
                            let cpu = MssqlProcessCpuPoint::from_original(&set, &context).unwrap();
                            assert!(
                                cpu.user_ms().is_some() && cpu.kernel_ms().is_some(),
                                "supported owned native process CPU totals must be measured, not skipped"
                            );
                            assert!(
                                cpu.sampled_ticks().parse::<u64>().unwrap()
                                    >= cpu.started_ticks().parse::<u64>().unwrap()
                            );
                            process_cpu_points += 1;
                        }
                        if source == culprit_mssql::read_sources::resources::TEMPDB_METADATA_MEMORY.id {
                            if set.identity.qualifiers.get("kind").map(String::as_str)
                                == Some(MSSQL_TEMPDB_METADATA_FEATURE_KIND)
                            {
                                let feature = TempdbMetadataFeature::from_original(&set, &context).unwrap();
                                assert_eq!(feature.enabled(), expected_metadata_enabled);
                                tempdb_metadata_features += 1;
                            } else {
                                TempdbMetadataConsumer::from_original(&set, &context).unwrap();
                                tempdb_metadata_consumers += 1;
                            }
                        }
                        counter_sources.insert(source);
                    }
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        crate::mssql::MssqlFact::MssqlInstanceResources(point),
                    )) => {
                        assert_eq!(source, INSTANCE_RESOURCES_SOURCE);
                        assert!(point.is_valid());
                        assert!(point.matches_context(&description.snapshot_read_context().unwrap()));
                        instance_points += 1;
                    }
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        crate::mssql::MssqlFact::MssqlOperationalSpace(space),
                    )) => {
                        assert_eq!(space.scope, culprit_model::resources::FileScope::Server);
                        assert_eq!(space.database, None);
                        match space.population {
                            StoragePopulation::SharedTempdbTransactionLog => {
                                assert_eq!(source, source_id::LOG_CAPACITY);
                                let total = space.total_bytes.unwrap();
                                let used = space.used_bytes.unwrap();
                                assert!(total.get() > 0 && used <= total);
                                assert!(space.parts.is_empty());
                                tempdb_log_points += 1;
                            }
                            StoragePopulation::SharedTempdbDataFiles => {
                                assert_eq!(source, source_id::TEMP_CAPACITY);
                                tempdb_data_points += 1;
                            }
                            _ => panic!("an app-database allocation cannot enter the shared tempdb capture"),
                        }
                    }
                    _ => {}
                }
            }
        }
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(records, snapshot.records as usize);
    assert_eq!(instance_points, 1, "the seventh family retains its raw instance point without admission");
    assert_eq!(common_counter_points, 1, "one native Common aggregate; no rate, owner or cost qualification");
    assert_eq!(process_cpu_points, 1, "one actual same-query process CPU point; no utilization or cost qualification");
    assert_eq!(tempdb_log_points, 1, "native tempdb log visibility must be proved, never skipped");
    assert_eq!(tempdb_data_points, 1, "data and log retain independent source populations");
    assert_eq!(tempdb_metadata_features, 1, "native feature state is measured once, including when disabled");
    assert_eq!(tempdb_metadata_features + tempdb_metadata_consumers, metadata.records);
    if expected_metadata_enabled == Some(true) {
        assert!(tempdb_metadata_consumers > 0, "the enabled native control must exercise consumer decoding");
    } else {
        assert_eq!(tempdb_metadata_consumers, 0, "disabled metadata cannot manufacture consumer measurements");
    }
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(member.source_shutdown(), SourceShutdown::Quiescent);
    assert_eq!(
        native_governor_kinds,
        BTreeSet::from([
            MssqlResourceGovernorCounterKind::WorkloadGroup,
            MssqlResourceGovernorCounterKind::ResourcePool
        ]),
        "both native populations must be observed; this is not a zero-demand or cost proof"
    );

    let not_requested = member
        .acquire("owned-shared-native", &SnapshotOptions { collect_shared_resources: false, ..Default::default() })
        .await
        .and_then(|input| input.compose(member.engine(), &roster))
        .unwrap();
    assert!(culprit_mssql::facts::scan::instance_resources(&not_requested).is_none());
    let not_requested_shared_counters = not_requested
        .pressure
        .as_ref()
        .and_then(|pressure| pressure.native.resource_counters.as_deref())
        .unwrap_or_default()
        .iter()
        .filter(|set| memory_clerk_candidate(set) || scheduler_candidate(set))
        .count();
    assert_eq!(not_requested_shared_counters, 0);
    for name in [
        culprit_mssql::read_sources::resources::MEMORY_CLERKS.id,
        culprit_mssql::read_sources::resources::SCHEDULERS.id,
        culprit_mssql::read_sources::resources::INSTANCE_RESOURCES.id,
    ] {
        assert_eq!(
            not_requested.sources.iter().find(|source| source.source == name).unwrap().state,
            SourceState::NotApplicable,
            "unrequested scan source {name}",
        );
    }

    let shared = member
        .acquire("owned-shared-native", &SnapshotOptions { collect_shared_resources: true, ..Default::default() })
        .await
        .and_then(|input| input.compose(member.engine(), &roster))
        .unwrap();
    let pressure = shared.pressure.as_ref().unwrap();
    let scan_instance = culprit_mssql::facts::scan::instance_resources(&shared).unwrap();
    assert!(scan_instance.read_complete);
    assert!(scan_instance.observation.as_ref().is_some_and(|point| point.is_valid()));
    let scan_counters = pressure.native.resource_counters.as_deref().unwrap();
    assert!(scan_counters.iter().all(|set| set.is_valid() && set.scope == MeasurementScope::Server));
    assert!(scan_counters.iter().any(memory_clerk_candidate));
    assert!(scan_counters.iter().any(scheduler_candidate));
    for name in [
        culprit_mssql::read_sources::resources::MEMORY_CLERKS.id,
        culprit_mssql::read_sources::resources::SCHEDULERS.id,
    ] {
        assert!(counter_sources.contains(name), "native collector source {name}");
        assert_eq!(
            shared.sources.iter().find(|source| source.source == name).unwrap().state,
            SourceState::Collected,
            "native scan source {name}",
        );
    }
    assert_eq!(member.source_shutdown(), SourceShutdown::Quiescent);
    assert_eq!(master.source_shutdown(), SourceShutdown::Quiescent);
}

#[tokio::test]
#[ignore = "requires the owned loopback SQL Server provider fixture"]
async fn owned_instance_wait_counters_bind_valid_server_observations_with_unknown_reset() {
    let roster = culprit_portable_roster::builtin_roster();
    let fixture = OwnedSourceFixture::open("culprit").await.unwrap();
    let member = MssqlBinding::bind(fixture.provider());
    let identity = instance(&member).await;
    let request = CollectionRequest {
        subject: CollectionSubject::Shared { resource: identity.clone() },
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::WaitCounters,
        ))),
        budget: CollectionBudget::default(),
    };
    let mut source = member.telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    let description = source.describe().await.unwrap();
    assert_eq!(description.target, CollectionTarget::Shared(identity));
    assert!(description.is_partition_qualified());
    let owner = roster.require(&description.target.engine()).unwrap();
    let capture = CaptureIdentity { observation_id: "owned-instance-wait-counters".into(), revision: None };
    let mut cursor = None;
    let mut counters = Vec::new();
    loop {
        let CollectionRead::Page { records, next_cursor } =
            source.read_page(TelemetryStream::WaitCounterSamples, cursor.as_deref()).await.unwrap()
        else {
            panic!("owned wait-counter page")
        };
        for record in records {
            let exported = ExportedRecord::new_in(&description, &capture, record, owner).unwrap();
            assert_eq!(
                serde_json::from_slice::<ExportedRecord>(&serde_json::to_vec(&exported).unwrap()).unwrap(),
                exported
            );
            let TelemetryRecord::WaitCounter(row) = exported.record else { panic!("wait-counter record") };
            assert!(row.is_valid());
            assert!(row.is_valid_for(culprit_portable_roster::engine_ids::MSSQL));
            assert_eq!(row.scope, MeasurementScope::Server);
            assert_eq!(row.reset, culprit_model::time::ResetMarker::Unknown);
            counters.push(row);
        }
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert!(!counters.is_empty());
    assert!(description.wait_counters(counters, true).unwrap().is_valid());
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(member.source_shutdown(), SourceShutdown::Quiescent);
}
