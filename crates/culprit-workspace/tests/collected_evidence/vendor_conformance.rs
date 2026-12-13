//! Private conformance export from the existing typed corpus through original recovery and shared projection.
//! No provider opens, SQL, source qualification, replacement model definitions or runtime registry.

use culprit_core::evidence::Envelope;
use culprit_core::evidence::RecoveryRecords;
use culprit_model::plan::digest;
use culprit_portable_roster::engine_ids;

use culprit_core::telemetry::*;
use culprit_evidence::analytical::catalog::LogicalCatalog;
use serde_json::{Value, json};
use std::{fs::OpenOptions, io::Write, path::PathBuf};

struct Case {
    family: &'static str,
    name: String,
    recovery: culprit_workspace::capture_fixtures::Recovery,
}

#[tokio::test]
#[ignore = "exports private conformance evidence only when an explicit output path is supplied"]
async fn export_vendor_field_conformance_from_canonical_original_evidence() {
    let output = PathBuf::from(std::env::var_os("CULPRIT_VENDOR_CONFORMANCE_OUTPUT").expect("explicit private output"));
    assert!(output.is_absolute(), "the output must name an absolute private artifact");
    let catalog = LogicalCatalog::new().unwrap();
    let mut cases = Vec::new();
    for (sequence, (family, name, source, rows)) in (10..).zip(inputs()) {
        // Shared corpora also contain other providers. Preserve them as negative controls; they cannot
        // establish coverage for a Microsoft field, whose verifier also checks the original engine.
        let family = if source.target.engine() == engine_ids::MSSQL { family } else { "foreign-source-controls" };
        let original = rows.clone();
        let recovery = culprit_workspace::capture_fixtures::Recovery::capture(
            "field-conformance",
            catalog.digest(),
            source,
            rows,
            sequence,
        );
        cases.push(export_case(Case { family, name, recovery }, Some(&original), &catalog).await);
    }
    // Existing interval fixtures already own their original query source, counter meanings and receipts.
    for (name, recovery) in [
        ("interval", crate::common::collector::interval_queries("field-conformance", catalog.digest())),
        ("cumulative", crate::common::collector::cumulative_queries("field-conformance", catalog.digest())),
        ("wait-exact", crate::common::waits("field-conformance", catalog.digest(), 10_000, false, true)),
    ] {
        cases.push(
            export_case(
                Case { family: "additional-original-counter-controls", name: name.into(), recovery },
                None,
                &catalog,
            )
            .await,
        );
    }
    let schemas = catalog
        .schemas()
        .map(|(stream, schema)| {
            json!({
                "stream":stream, "table":schema.table(), "digest":schema.digest(), "fields":schema.fields(),
            })
        })
        .collect::<Vec<_>>();
    let sources = culprit_mssql_provider::sources::ALL
        .iter()
        .map(|source| {
            json!({
                "id":source.name, "description_key":source.reads, "delivers":source.delivers,
            })
        })
        .collect::<Vec<_>>();
    let profile = &culprit_mssql::resources::performance::PROFILE;
    let counters = profile
        .fields
        .iter()
        .map(|field| {
            let instances = match field.instances {
                PerformanceCounterInstances::Uninstanced => json!({"kind":"uninstanced"}),
                PerformanceCounterInstances::Named(names) => json!({"kind":"named", "names":names}),
                PerformanceCounterInstances::Any => json!({"kind":"any"}),
            };
            json!({"id":field.id, "native_object_family":field.object_family, "native_name":field.native_name,
            "instances":instances, "unit":field.unit, "nature":field.nature, "family":field.family,
            "ratio":field.ratio, "application_projection":field.application})
        })
        .collect::<Vec<_>>();
    let value = json!({
        "conformance_export_version":1,
        "evidence_kind":"synthetic-existing-typed-corpus-through-original-recovery-and-shared-projection",
        "native_acquisition_executed":false,
        "native_cost_qualified":false,
        "source_catalog_sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../engines/mssql/provider/src/sources.rs"))),
        "recipe_catalog_sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/src/registry/mssql/recipes.rs"))),
        "schema_digest":catalog.digest(), "schemas":schemas, "sources":sources,
        "recipes":culprit_workspace::registry::registration(culprit_portable_roster::engine_ids::MSSQL).unwrap().telemetry_recipes().to_vec(),
        "performance_counter_profile":{"native_object":profile.native_object, "selection":profile.selection, "fields":counters,"database_field_ids":profile.database_field_ids},
        "field_context_export_version":1,"field_context_contracts":field_context_contracts(),
        "database_property_contract_export_version":1,"database_property_contracts":database_property_contracts(),
        "suspect_page_contract_export_version":1,"suspect_page_contracts":suspect_page_contracts(),
        "scheduler_contract_export_version":1,"scheduler_contracts":scheduler_contracts(),
        "cases":cases,
    });
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(output).expect("exclusive private artifact creation");
    serde_json::to_writer_pretty(&mut file, &value).unwrap();
    file.write_all(b"\n").unwrap();
    eprintln!(
        "exported {} canonical corpus cases; no native acquisition or qualification",
        value["cases"].as_array().unwrap().len()
    );
}

async fn export_case(case: Case, expected: Option<&[TelemetryRecord]>, catalog: &LogicalCatalog) -> Value {
    let mut rows = Vec::new();
    let mut originals = Vec::new();
    let manifest = &case.recovery.manifest;
    manifest.validate().unwrap();
    for batch in &manifest.batches {
        let schema = catalog.get(batch.stream).unwrap();
        let envelope = Envelope::new(manifest, &batch.batch_id).unwrap();
        let mut reader = RecoveryRecords::open(&case.recovery, batch).await.unwrap();
        let mut ordinal = 0;
        while let Some(record) = reader.next().await.unwrap() {
            ordinal += 1;
            assert_eq!(
                record,
                ExportedRecord::new(&manifest.source, &manifest.capture, record.record.clone()).unwrap()
            );
            let prepared = envelope.input(ordinal, &record).unwrap();
            let projected = schema.project(&prepared).unwrap();
            let logical = schema
                .fields()
                .iter()
                .zip(&projected)
                .map(|(field, value)| (field.name.to_owned(), value.clone()))
                .collect::<serde_json::Map<_, _>>();
            let wire: Value = serde_json::from_slice(&schema.encode(&projected).unwrap()).unwrap();
            let resource_wait_time_ms = match &record.record {
                TelemetryRecord::WaitCounter(wait) => wait.resource_wait_time_ms(),
                _ => None,
            };
            let payload_pointers =
                record.record.definition_payloads().map(|field| field.pointer.to_string()).collect::<Vec<_>>();
            rows.push(json!({"original":record, "logical":logical, "warehouse":wire,
                "derived_resource_wait_ms":resource_wait_time_ms, "definition_payload_pointers":payload_pointers}));
            originals.push(record.record);
        }
        assert_eq!(ordinal, batch.rows.len(), "EOF verified the complete byte/hash/count receipt");
    }
    if let Some(expected) = expected {
        let mut wanted = expected
            .iter()
            .map(|row| {
                let canonical = ExportedRecord::new(&manifest.source, &manifest.capture, row.clone()).unwrap();
                serde_json::to_string(&canonical.record).unwrap()
            })
            .collect::<Vec<_>>();
        let mut actual = originals.iter().map(|row| serde_json::to_string(row).unwrap()).collect::<Vec<_>>();
        wanted.sort();
        actual.sort();
        assert_eq!(actual, wanted, "no missing/extra original corpus members after canonical recovery");
    }
    let field_context = field_context(case.family, &manifest.source, &originals);
    json!({"family":case.family, "name":case.name, "manifest":manifest, "rows":rows,"field_context":field_context})
}

fn inputs() -> Vec<(&'static str, String, CollectionDescription, Vec<TelemetryRecord>)> {
    let mut cases = Vec::new();
    for case in culprit_workspace::capture_fixtures::database_properties::DatabasePropertiesCase::ALL {
        let (s, r) = culprit_workspace::capture_fixtures::database_properties::database_properties_evidence(case);
        cases.push(("database-properties", format!("{case:?}"), s, r));
    }
    for case in culprit_workspace::capture_fixtures::suspect_pages::SuspectPageHistoryCase::ALL {
        let (source, rows) = culprit_workspace::capture_fixtures::suspect_pages::suspect_page_history_evidence(case);
        cases.push(("suspect-page-history", format!("{case:?}"), source, rows));
    }
    for case in culprit_workspace::capture_fixtures::backup_history::BackupHistoryCase::ALL {
        let (s, r) = culprit_workspace::capture_fixtures::backup_history::backup_history_evidence(case);
        cases.push(("backup-history", format!("{case:?}"), s, r));
    }
    for case in culprit_workspace::capture_fixtures::change_feed::ChangeFeedCase::ALL {
        let (source, rows) = culprit_workspace::capture_fixtures::change_feed::change_feed_evidence(case);
        cases.push(("change-feed", format!("{case:?}"), source, rows));
    }
    for case in culprit_workspace::capture_fixtures::cdc::CdcCase::ALL {
        let (s, r) = culprit_workspace::capture_fixtures::cdc::cdc_evidence(case);
        cases.push(("cdc", format!("{case:?}"), s, r));
    }
    for case in culprit_workspace::capture_fixtures::memory_clerks::MemoryClerkCase::ALL {
        let (s, r) = culprit_workspace::capture_fixtures::memory_clerks::memory_clerk_evidence(case);
        cases.push(("memory-clerks", format!("{case:?}"), s, r));
    }
    for case in culprit_workspace::capture_fixtures::performance_counters::PerformanceCounterCase::ALL {
        let (s, r) = culprit_workspace::capture_fixtures::performance_counters::performance_counter_evidence(case);
        cases.push(("performance-counters", format!("{case:?}"), s, r));
    }
    for case in culprit_workspace::capture_fixtures::performance_counters::database::DatabasePerformanceCounterCase::ALL
    {
        let (s, r) =
            culprit_workspace::capture_fixtures::performance_counters::database::database_performance_counter_evidence(
                case,
            );
        cases.push(("database-performance-counters", format!("{case:?}"), s, r));
    }
    for case in culprit_workspace::capture_fixtures::instance_resources::InstanceResourceCase::ALL {
        let (s, r) = culprit_workspace::capture_fixtures::instance_resources::instance_resource_evidence(case);
        cases.push(("instance-resources", format!("{case:?}"), s, r));
    }
    for case in culprit_workspace::capture_fixtures::instance_resources::schedulers::SchedulerCase::ALL {
        let (s, r) =
            culprit_workspace::capture_fixtures::instance_resources::schedulers::instance_resource_scheduler_evidence(
                case,
            );
        cases.push(("schedulers", format!("{case:?}"), s, r));
    }
    for case in culprit_workspace::capture_fixtures::wait_counters::WaitCounterCase::ALL {
        let (s, r) = culprit_workspace::capture_fixtures::wait_counters::wait_counter_evidence(case);
        cases.push(("wait-counters", format!("{case:?}"), s, r));
    }
    for case in culprit_workspace::capture_fixtures::session_census::SessionCensusCase::ALL {
        let (s, r) = culprit_workspace::capture_fixtures::session_census::session_census_evidence(case);
        cases.push(("session-census", format!("{case:?}"), s, r));
    }
    for case in culprit_workspace::capture_fixtures::storage::StorageCase::ALL {
        let (s, r) = culprit_workspace::capture_fixtures::storage::storage_evidence(case);
        cases.push(("storage", format!("{case:?}"), s, r));
    }
    for case in culprit_workspace::capture_fixtures::table_full_text::TableFullTextCase::ALL {
        let (s, r) = culprit_workspace::capture_fixtures::table_full_text::table_full_text_evidence(case);
        cases.push(("table-catalog", format!("{case:?}"), s, r));
    }
    for (case, source, records) in culprit_workspace::capture_fixtures::tuning::tuning_evidence_cases() {
        cases.push(("tuning", format!("{case:?}"), source, records));
    }
    for case in culprit_workspace::capture_fixtures::mssql_agent_jobs::MssqlAgentJobsCase::ALL {
        let (s, r) = culprit_workspace::capture_fixtures::mssql_agent_jobs::mssql_agent_jobs_evidence(*case);
        cases.push(("agent-jobs", format!("{case:?}"), s, r));
    }
    for (family, values) in [
        ("activity", culprit_workspace::capture_fixtures::activity::activity_evidence_cases()),
        ("file-io", culprit_workspace::capture_fixtures::file_io::file_io_evidence_cases()),
        (
            "columnstore-index-catalog",
            culprit_workspace::capture_fixtures::columnstore::columnstore_configuration_evidence_cases(),
        ),
        ("replication", culprit_workspace::capture_fixtures::replication::replication_evidence_cases()),
        ("resource-role", culprit_workspace::capture_fixtures::resource_io::resource_role_evidence_cases()),
        ("query-waits", culprit_workspace::capture_fixtures::queries::query_wait_evidence_cases()),
    ] {
        for (index, (source, records)) in values.into_iter().enumerate() {
            if source.target.engine() == engine_ids::MSSQL {
                cases.push((family, index.to_string(), source, records));
            }
        }
    }
    for (family, (source, records)) in [
        ("oom", culprit_workspace::capture_fixtures::observations::memory_failure_evidence()),
        ("query-runtime", crate::common::boxed_query_history::boxed_query_history_evidence()),
    ] {
        cases.push((family, "original".into(), source, records));
    }
    let (source, record) = crate::common::collector::pool_history();
    cases.push(("pool-resource-history", "original".into(), source, vec![record]));
    for case in culprit_workspace::capture_fixtures::collector_connections::CollectorConnectionCase::ALL {
        let (s, r) = culprit_workspace::capture_fixtures::collector_connections::collector_connection_evidence(case);
        cases.push(("collector-connections", format!("{case:?}"), s, r));
    }
    for case in culprit_workspace::capture_fixtures::managed_instance_resources::ManagedInstanceResourceCase::ALL {
        let (s, r) =
            culprit_workspace::capture_fixtures::managed_instance_resources::managed_instance_resource_case(case);
        cases.push(("managed-instance-resources", format!("{case:?}"), s, r));
    }
    for (index, (s, r)) in culprit_workspace::capture_fixtures::mssql_schema_catalogs::mssql_schema_catalog_evidence(
        culprit_workspace::capture_fixtures::mssql_schema_catalogs::MssqlSchemaCatalogCase::Exact,
    )
    .into_iter()
    .enumerate()
    {
        cases.push(("schema-catalog", format!("Exact-{index}"), s, r));
    }
    for case in culprit_workspace::capture_fixtures::session_census::recent::RecentClientCase::ALL {
        let (s, r) = culprit_workspace::capture_fixtures::session_census::recent::recent_client_evidence(case);
        cases.push(("recent-clients", case.name().into(), s, r));
    }
    for (index, (s, r)) in
        culprit_workspace::capture_fixtures::instance_resources::process_cpu_profile::process_cpu_interval_evidence(
            culprit_workspace::capture_fixtures::instance_resources::process_cpu_profile::ProcessCpuIntervalCase::Exact,
        )
        .into_iter()
        .enumerate()
    {
        cases.push(("process-cpu", format!("Exact-{index}"), s, r));
    }
    cases
}

// The canonical recovery above verifies the whole original before either existing pure interpreter runs.
// This is controlled corpus replay, not a native source/profile or cost acceptance receipt.
fn field_context(family: &str, source: &CollectionDescription, records: &[TelemetryRecord]) -> Option<Value> {
    match family {
        "change-feed" => {
            let rows = records
                .iter()
                .map(|record| {
                    let TelemetryRecord::Operational(row) = record else { panic!("original change-feed rows") };
                    row
                })
                .collect::<Vec<_>>();
            let report = culprit_core::telemetry::change_feed_from_original(source, &rows, true).unwrap();
            Some(json!({"change_feed":report}))
        }

        "schedulers" => {
            let rows = records
                .iter()
                .map(|row| {
                    let TelemetryRecord::Operational(row) = row else { panic!("original scheduler Operational row") };
                    row.clone()
                })
                .collect::<Vec<_>>();
            let report = culprit_core::analysis::instance_resources::explain_source(source, &rows, true).unwrap();
            Some(json!({"instance_resources":report}))
        }

        "session-census" => {
            let rows = records
                .iter()
                .map(|record| {
                    let TelemetryRecord::Activity(observation) = record else {
                        panic!("original census Activity rows")
                    };
                    ActivityFrameRow { observation, reference: None }
                })
                .collect::<Vec<_>>();
            let frame = ActivityFrameEvidence::new(source, &rows, true).unwrap();
            let report = culprit_core::analysis::session_census::explain_frame(&frame).unwrap();
            Some(json!({"session_census":report}))
        }
        "database-performance-counters" => {
            let rows = records
                .iter()
                .map(|record| {
                    let TelemetryRecord::Operational(row) = record else { panic!("original selected counter rows") };
                    row
                })
                .collect::<Vec<_>>();
            let snapshot = source.observation.snapshot().unwrap();
            let [coverage] = snapshot.sources.as_slice() else { panic!("one original selected source") };
            let report = culprit_core::analysis::performance_counters::explain_source_in(
                source,
                coverage,
                &rows,
                true,
                culprit_model::engine_access::EngineAccess::admitted(
                    culprit_portable_roster::builtin_roster()
                        .require(&culprit_portable_roster::engine_ids::MSSQL)
                        .unwrap(),
                ),
            )
            .unwrap();
            let SourceObservation::Snapshot {
                header: None,
                scope:
                    Some(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::DatabasePerformanceCountersScope { native_database, .. },
                    )),
                ..
            } = &source.observation
            else {
                panic!("original native database header")
            };
            Some(json!({"performance_counters":report,"native_database_key":native_database.key().unwrap()}))
        }
        _ => None,
    }
}

fn field_context_contracts() -> Vec<Value> {
    [
        json!({"path":"crates/engines/mssql/provider/src/activity/session_context.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../engines/mssql/provider/src/activity/session_context.rs")))}),
        json!({"path":"crates/culprit-core/src/telemetry/activity/session_context.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../culprit-core/src/telemetry/activity/session_context.rs")))}),
        json!({"path":"crates/culprit-core/src/analysis/views/session_census.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../culprit-core/src/analysis/views/session_census.rs")))}),
        json!({"path":"crates/engines/mssql/provider/src/performance/database.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../engines/mssql/provider/src/performance/database.rs")))}),
        json!({"path":"crates/culprit-core/src/telemetry/performance_counters/mssql/database.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../culprit-core/src/telemetry/performance_counters/mssql/database.rs")))}),
        json!({"path":"crates/culprit-core/src/analysis/views/mssql/performance_counters.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../culprit-core/src/analysis/views/mssql/performance_counters.rs")))}),
        json!({"path":"crates/culprit-core/src/telemetry/publication/mssql/database_counter_contexts.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../culprit-core/src/telemetry/publication/mssql/database_counter_contexts.rs")))}),
        json!({"path":"crates/culprit-core/src/telemetry/publication/context/mssql.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../culprit-core/src/telemetry/publication/context/mssql.rs")))}),
    ].into_iter().collect()
}

// Compiled owners of the existing property corpus and exact native Details projection.
fn database_property_contracts() -> Vec<Value> {
    [
        json!({"path":"crates/engines/mssql/provider/src/database_properties.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../engines/mssql/provider/src/database_properties.rs")))}),
        json!({"path":"crates/culprit-core/src/telemetry/mssql/database_properties.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../culprit-core/src/telemetry/mssql/database_properties.rs")))}),
        json!({"path":"crates/engines/mssql/knowledge/src/catalog/database_properties/report.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../engines/mssql/knowledge/src/catalog/database_properties/report.rs")))}),
        json!({"path":"crates/culprit-workspace/tests/common/capture_fixtures/database_properties.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/tests/common/capture_fixtures/database_properties.rs")))}),
        json!({"path":"fixtures/database-properties.native.json","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../../fixtures/database-properties.native.json")))}),
        json!({"path":"crates/culprit-core/src/telemetry/publication/prepared/mssql.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../culprit-core/src/telemetry/publication/prepared/mssql.rs")))}),
    ].into_iter().collect()
}

// These exact compiled owners bind the new existing corpus and its single native acquisition contract.
fn suspect_page_contracts() -> Vec<Value> {
    vec![
        json!({"path":"crates/engines/mssql/provider/src/operations/native/suspect_pages.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../engines/mssql/provider/src/operations/native/suspect_pages.rs")))}),
        json!({"path":"crates/engines/mssql/provider/src/operations/native.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../engines/mssql/provider/src/operations/native.rs")))}),
        json!({"path":"crates/engines/mssql/provider/src/operations.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../engines/mssql/provider/src/operations.rs")))}),
        json!({"path":"crates/engines/mssql/knowledge/src/local_point.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../engines/mssql/knowledge/src/local_point.rs")))}),
        json!({"path":"crates/engines/mssql/provider/src/telemetry/local_point.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../engines/mssql/provider/src/telemetry/local_point.rs")))}),
        json!({"path":"crates/engines/mssql/provider/src/telemetry/database_observation.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../engines/mssql/provider/src/telemetry/database_observation.rs")))}),
        json!({"path":"crates/culprit-core/src/facts/mssql/local_point.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../culprit-core/src/facts/mssql/local_point.rs")))}),
        json!({"path":"crates/culprit-core/src/telemetry/mssql/suspect_pages.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../culprit-core/src/telemetry/mssql/suspect_pages.rs")))}),
        json!({"path":"crates/culprit-core/src/analysis/views/mssql/suspect_pages.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../culprit-core/src/analysis/views/mssql/suspect_pages.rs")))}),
        json!({"path":"crates/engines/mssql/knowledge/src/suspect_pages/section.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../engines/mssql/knowledge/src/suspect_pages/section.rs")))}),
        json!({"path":"crates/engines/mssql/knowledge/src/suspect_pages.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../engines/mssql/knowledge/src/suspect_pages.rs")))}),
        json!({"path":"crates/culprit-workspace/tests/common/capture_fixtures/suspect_pages.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/tests/common/capture_fixtures/suspect_pages.rs")))}),
    ]
}

// Compiled source/semantic/consumer owners for the same original scheduler corpus, not native qualification.
fn scheduler_contracts() -> Vec<Value> {
    vec![
        json!({"path":"crates/culprit-core/src/telemetry/counters/schedulers.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../culprit-core/src/telemetry/counters/schedulers.rs")))}),
        json!({"path":"crates/engines/mssql/provider/src/schedulers/fields.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../engines/mssql/provider/src/schedulers/fields.rs")))}),
        json!({"path":"crates/culprit-core/src/analysis/views/mssql/instance_resources/schedulers.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../culprit-core/src/analysis/views/mssql/instance_resources/schedulers.rs")))}),
        json!({"path":"crates/culprit-core/src/retained_synthesis/collected_resources/mssql/instance_resources.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../culprit-core/src/retained_synthesis/collected_resources/mssql/instance_resources.rs")))}),
        json!({"path":"crates/culprit-workspace/tests/common/capture_fixtures/instance_resources/schedulers.rs","sha256":digest(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/tests/common/capture_fixtures/instance_resources/schedulers.rs")))}),
    ]
}

mod verify;
