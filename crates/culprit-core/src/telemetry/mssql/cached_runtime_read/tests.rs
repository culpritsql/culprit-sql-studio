use super::{CachedRuntimeRead, CollectionDescription, SnapshotDataset, SourceObservation};
use crate::telemetry::NativeDataset;
use crate::telemetry::StateSnapshotDescription;
use crate::telemetry::suspect_page_observation;
use culprit_model::Counter;
use culprit_model::error::ErrorCode;
use culprit_model::{CaptureIdentity, plan::digest, valid_digest};
use culprit_model::{SourceContinuity, StateSourceCoverage};
use culprit_model::{
    native_counters::{CounterUnit, NativeCounterSample},
    workload::StatementOrigin,
};
use culprit_mssql::plan_cache::runtime::read::{
    CachedRuntimeReadOrigin, cached_statement_read_id, cached_statement_read_key,
};
use culprit_mssql::plan_cache::runtime::{
    CachedCounterDistribution, CachedRuntimeMetric, CachedStatementContext, CachedStatementRuntime,
};
use culprit_mssql::plan_capture::cache::CACHED_RUNTIME_READ_SOURCE;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::statements::CachedStatementIdentity;
use culprit_protocol::CollectionBudget;
use culprit_protocol::{CollectionTarget, SourcePartition};

fn read() -> CachedRuntimeRead {
    let mut context = crate::telemetry::native_read_context::tests::read_context();
    let runtime = CachedStatementRuntime {
        context: CachedStatementContext {
            identity: CachedStatementIdentity {
                plan_handle: "0x0102".into(),
                sql_handle: "0x0304".into(),
                statement_start_bytes: 0,
                statement_end_bytes: -1,
                created_without_offset: "2020-01-01T11:00:00.003".into(),
                plan_generation: "1".into(),
            },
            database_id: 7,
            query_hash: Some("0x0123456789ABCDEF".into()),
            origin: StatementOrigin::Unknown,
            monitoring_template_id: None,
            source_text_bytes: None,
            source_text_complete: false,
        },
        query_plan_hash: None,
        executions: Some(Counter::new(17)),
        counters: CachedRuntimeMetric::ALL
            .into_iter()
            .map(|metric| {
                (
                    metric,
                    CachedCounterDistribution {
                        total: Counter::new(9_007_199_254_740_993),
                        last: Counter::new(3),
                        minimum: Counter::new(0),
                        maximum: Counter::new(4),
                    },
                )
            })
            .collect(),
        last_execution_without_offset: Some("2020-01-01T11:30:00.003".into()),
        reset: culprit_model::time::ResetMarker::Unknown,
    };
    context.database_writable = None;
    let description = CollectionDescription {
        target: context.target,
        partition: context.partition,
        source: "logical-cache-reader".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime)),
            observed_from: context.observed_from,
            observed_until: context.observed_until,
            records: 1,
            sources: vec![StateSourceCoverage::observed("native-plan-cache".into(), 1, true)],
        }),
    };
    CachedRuntimeRead {
        origin: CachedRuntimeReadOrigin::NativeRead {
            read_id: cached_statement_read_id(&CaptureIdentity { observation_id: "1".repeat(32), revision: None })
                .unwrap(),
        },
        read_complete: true,
        description,
        observations: vec![crate::Observation::sample(
            "native-plan-cache",
            runtime.context.identity.key().unwrap(),
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlCachedRuntime(Box::new(runtime)),
            )),
        )],
    }
}

#[test]
fn exact_cache_entry_values_and_native_context_survive_without_an_archive_receipt() {
    let read = read();
    assert!(read.is_valid());
    let decoded: CachedRuntimeRead = serde_json::from_slice(&serde_json::to_vec(&read).unwrap()).unwrap();
    assert_eq!(decoded, read);
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlCachedRuntime(
        runtime,
    ))) = &decoded.observations[0].body
    else {
        panic!()
    };
    assert_eq!(runtime.counters[&CachedRuntimeMetric::SpilledPages].total, Counter::new(9_007_199_254_740_993));
    assert_ne!(
        decoded.description.source, decoded.observations[0].source,
        "logical and native namespaces are independent"
    );
    assert!(valid_digest(&read.read_key().unwrap()));
    assert!(!serde_json::to_string(&read).unwrap().contains("manifest_sha256"));
}

#[test]
fn missing_body_is_a_read_gap_and_never_rewrites_the_original_native_count() {
    let mut read = read();
    read.observations.clear();
    assert!(!read.is_valid());
    read.read_complete = false;
    assert!(read.is_valid());
    assert_eq!(read.description.observation.snapshot().unwrap().records, 1);
    let SourceObservation::Snapshot { snapshot, header: None, scope: None } = &mut read.description.observation else {
        panic!()
    };
    snapshot.sources[0] =
        StateSourceCoverage::unavailable("native-plan-cache".into(), ErrorCode::PermissionDenied, None);
    snapshot.records = 0;
    assert!(read.is_valid(), "a genuinely unavailable native source retains its own empty read and failure");
}

#[test]
fn a_query_hash_never_collapses_distinct_entries_or_repairs_a_duplicate_native_key() {
    let mut read = read();
    let mut next = read.observations[0].clone();
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlCachedRuntime(
        runtime,
    ))) = &mut next.body
    else {
        panic!()
    };
    runtime.context.identity.plan_generation = "2".into();
    next.key = runtime.context.identity.key().unwrap();
    read.observations.push(next);
    let SourceObservation::Snapshot { snapshot, header: None, scope: None } = &mut read.description.observation else {
        panic!()
    };
    snapshot.records = 2;
    snapshot.sources[0] = StateSourceCoverage::observed("native-plan-cache".into(), 2, true);
    assert!(read.is_valid(), "two incarnations of the same hash remain two native points");
    read.observations[1] = read.observations[0].clone();
    assert!(!read.is_valid());
}

#[test]
fn a_runtime_point_cannot_be_relabelled_as_a_statement_grant_during_or_after_paging() {
    use crate::telemetry::{PagedSnapshotDescription, TelemetryRecord};

    let mut read = read();
    let roster = culprit_portable_roster::builtin_roster();
    let engine = crate::test_support::engine(&roster, &read.description.target.engine());
    let record = TelemetryRecord::Operational(read.observations.remove(0));
    let snapshot = read.description.observation.snapshot().unwrap();
    let page = PagedSnapshotDescription {
        dataset: snapshot.dataset,
        observed_from: snapshot.observed_from.clone(),
        sources: vec![snapshot.sources[0].source.clone()],
    };
    let mut provisional = read.description.clone();
    provisional.observation = SourceObservation::paged(page);
    for mut source in [provisional, read.description] {
        let exported = record.clone().into_export(&source, engine.spec()).unwrap();
        exported.validate_retained_native_row(&source).unwrap();
        let dataset = match &mut source.observation {
            SourceObservation::Snapshot { snapshot, .. } => &mut snapshot.dataset,
            SourceObservation::PagedSnapshot { snapshot, .. } => &mut snapshot.dataset,
            _ => unreachable!(),
        };
        *dataset = SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::StatementGrants));
        assert!(record.clone().into_export(&source, engine.spec()).is_err());
        assert!(exported.validate_retained_native_row(&source).is_err());
    }
}

#[test]
fn a_generic_counter_cannot_stand_in_for_an_original_cache_point() {
    use crate::telemetry::TelemetryRecord;
    let mut read = read();
    let source = &read.description;
    let mut row = read.observations.remove(0);
    row.body = crate::ObservationBody::CounterSample(NativeCounterSample::gauge(
        "other-counter",
        1,
        CounterUnit::Count,
        culprit_model::MeasurementScope::Database,
        "other_native_view",
        "native_value",
    ));
    assert!(row.is_valid());
    let roster = culprit_portable_roster::builtin_roster();
    let engine = crate::test_support::engine(&roster, &source.target.engine());
    let other = TelemetryRecord::Operational(row);
    assert!(other.clone().into_export(source, engine.spec()).is_err());
    assert!(other.validate_retained_native_row(source).is_err());
}

#[test]
fn foreign_facts_undeclared_sources_and_impossible_rosters_are_rejected() {
    for change in ["kind", "native-source", "key", "count", "scope", "clock"] {
        let mut read = read();
        match change {
            "kind" => {
                read.observations[0].body = crate::ObservationBody::CounterSample(NativeCounterSample::gauge(
                    "unrelated-native-counter",
                    1,
                    CounterUnit::Count,
                    culprit_model::MeasurementScope::Database,
                    "unrelated_native_view",
                    "native_value",
                ))
            }
            "native-source" => read.observations[0].source = "undeclared-native-cache".into(),
            "key" => read.observations[0].key = digest(b"another-key"),
            "count" => {
                let SourceObservation::Snapshot { snapshot, header: None, scope: None } =
                    &mut read.description.observation
                else {
                    panic!()
                };
                snapshot.records = 0;
            }
            "scope" => {
                let CollectionTarget::Database(database) = &mut read.description.target else { panic!() };
                database.engine = culprit_portable_roster::engine_ids::POSTGRES;
                read.description.partition = SourcePartition::Target;
                assert!(
                    read.description.partition_is_consistent(),
                    "a valid foreign namespace cannot carry this native detail profile"
                );
            }
            "clock" => {
                let SourceObservation::Snapshot { snapshot, header: None, scope: None } =
                    &mut read.description.observation
                else {
                    panic!()
                };
                snapshot.observed_until = "2019-01-01T00:00:00Z".into();
            }
            _ => unreachable!(),
        }
        if change == "kind" {
            assert!(read.observations[0].is_valid(), "a valid foreign fact still is not a cache-runtime sample");
        }
        assert!(!read.is_valid(), "{change}");
    }
}

#[test]
fn read_reference_changes_with_native_scope_and_clock_but_is_not_counter_continuity() {
    let original = read();
    let key = original.read_key().unwrap();
    let mut changed = original.clone();
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlCachedRuntime(
        runtime,
    ))) = &mut changed.observations[0].body
    else {
        panic!()
    };
    runtime.counters.get_mut(&CachedRuntimeMetric::SpilledPages).unwrap().total = Counter::new(9_007_199_254_740_994);
    assert_eq!(
        changed.read_key().unwrap(),
        key,
        "row values are retained once and do not establish another read owner"
    );
    let SourceObservation::Snapshot { snapshot, header: None, scope: None } = &mut changed.description.observation
    else {
        panic!()
    };
    snapshot.observed_until = "2020-01-01T12:00:02Z".into();
    assert_ne!(changed.read_key().unwrap(), key);
    let mut changed = original;
    let SourcePartition::InstanceLocal { epoch, .. } = &mut changed.description.partition else { panic!() };
    *epoch = Some("new-native-process".into());
    assert_ne!(changed.read_key().unwrap(), key);
}

fn snapshot(read: CachedRuntimeRead) -> crate::SnapshotDraft {
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    crate::facts::mssql::set_cached_runtime(&mut snapshot, Some(Box::new(read))).unwrap();
    snapshot
}

#[test]
fn sharing_keeps_native_numbers_and_masks_reader_scope_and_unknown_labels_idempotently() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut read = read();
    let CollectionTarget::Database(database) = &mut read.description.target else { panic!() };
    database.location = culprit_model::identity::DatabaseLocation::Server {
        host: "private-cache-route.invalid".into(),
        port: 1433,
        instance: Some("private-cache-instance".into()),
    };
    database.incarnation = Some("private-cache-database-generation".into());
    let SourcePartition::InstanceLocal { member: Some(member), epoch } = &mut read.description.partition else {
        panic!()
    };
    member.namespace.id = "private-cache-machine".into();
    member.native.id = "private-cache-member".into();
    *epoch = Some("private-cache-process".into());
    read.description.source = "private-cache-reader-label".into();
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut read.description.observation
    else {
        panic!()
    };
    header.sources[0].source = "private-cache-native-label".into();
    read.observations[0].source = "private-cache-native-label".into();
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlCachedRuntime(
        runtime,
    ))) = &mut read.observations[0].body
    else {
        panic!()
    };
    runtime.reset = culprit_model::time::ResetMarker::Generation("private-cache-counter-generation".into());
    assert!(read.is_valid());
    let original = snapshot(read);
    let first = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
    let shared = crate::facts::mssql::cached_runtime(&first).unwrap();
    assert!(shared.is_valid());
    let text = serde_json::to_string(shared).unwrap();
    assert!(!text.contains("private-cache-"));
    assert!(text.contains("9007199254740993"));
    assert!(text.contains("2020-01-01T11:30:00.003"));
    assert_eq!(
        crate::facts::mssql::cached_runtime(
            &crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &first)).unwrap()
        ),
        crate::facts::mssql::cached_runtime(&first)
    );
    assert!(
        serde_json::to_string(crate::facts::mssql::cached_runtime(&original).unwrap())
            .unwrap()
            .contains("private-cache-route.invalid")
    );
}

#[test]
fn invalid_original_rows_are_withheld_before_masking_and_the_explicit_gap_survives_sharing_again() {
    let roster = culprit_portable_roster::builtin_roster();
    for malformed_key in [false, true] {
        let mut read = read();
        if malformed_key {
            read.observations[0].key = digest(b"changed-original-key");
        } else {
            read.observations[0].body = suspect_page_observation(
                culprit_mssql::suspect_pages::sample(
                    culprit_mssql::suspect_pages::SuspectPageRow {
                        database: "private-foreign-cache-fact".into(),
                        native_database_id: 7,
                        database_writable: Some(true),
                        active_rows: culprit_model::Counter::new(1),
                        retained_rows: culprit_model::Counter::new(1),
                        last_reported_time_without_offset: None,
                    },
                    culprit_model::UtcInstant::parse("2020-01-01T00:00:00Z").unwrap(),
                )
                .unwrap(),
            )
            .body;
        }
        assert!(!read.is_valid());
        let original = snapshot(read);
        let first = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
        assert!(crate::facts::mssql::cached_runtime(&first).is_none());
        assert!(first.sources.iter().any(|source| source.source == CACHED_RUNTIME_READ_SOURCE
            && source.state == culprit_model::coverage::SourceState::Unavailable));
        assert!(!serde_json::to_string(&first).unwrap().contains("private-foreign-cache-fact"));
        let second = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &first)).unwrap();
        let gap = second.sources.iter().find(|source| source.source == CACHED_RUNTIME_READ_SOURCE).unwrap();
        assert_eq!(gap.state, culprit_model::coverage::SourceState::Unavailable);
        assert_eq!(gap.reason_text(), Some(culprit_model::t!("view.completed_spills.invalid").as_str()));
        assert!(crate::facts::mssql::cached_runtime(&second).is_none());
    }
}

#[test]
fn private_source_label_masking_collisions_withhold_the_carrier_instead_of_overwriting_a_point() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut read = read();
    let original_label = "private-cache-source-collision-a";
    let colliding_label = "private-cache-source-collision-b";
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut read.description.observation
    else {
        panic!()
    };
    header.records = 2;
    header.sources = vec![
        StateSourceCoverage::observed(original_label.into(), 1, true),
        StateSourceCoverage::observed(colliding_label.into(), 1, true),
    ];
    read.observations[0].source = original_label.into();
    let mut second = read.observations[0].clone();
    second.source = colliding_label.into();
    read.observations.push(second);
    assert!(read.is_valid(), "independent original native namespaces remain distinct before sharing");
    let mut original = snapshot(read);
    let shared_token = culprit_model::RedactionToken::parse(&format!("redacted-{}", "a".repeat(64))).unwrap();
    original.redaction_stamps = Some(culprit_model::RedactionStamps::from_entries(std::collections::BTreeMap::from([
        ((culprit_model::SensitiveKind::SourceName, original_label.to_owned()), shared_token.clone()),
        ((culprit_model::SensitiveKind::SourceName, colliding_label.to_owned()), shared_token),
    ])));
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
    assert!(crate::facts::mssql::cached_runtime(&shared).is_none());
    assert!(shared.sources.iter().any(|source| source.source == CACHED_RUNTIME_READ_SOURCE
        && source.state == culprit_model::coverage::SourceState::Unavailable));
    assert!(!serde_json::to_string(&shared).unwrap().contains(original_label));
    assert!(!serde_json::to_string(&shared).unwrap().contains(colliding_label));
    assert_eq!(crate::facts::mssql::cached_runtime(&original).unwrap().observations.len(), 2);
}

#[test]
fn original_read_owner_is_independent_from_scope_body_completeness_and_counters() {
    let original = read();
    let mut other = original.clone();
    other.origin = CachedRuntimeReadOrigin::NativeRead {
        read_id: cached_statement_read_id(&CaptureIdentity { observation_id: "2".repeat(32), revision: None }).unwrap(),
    };
    assert!(other.is_valid());
    assert_eq!(other.description, original.description);
    assert_ne!(other.read_key().unwrap(), original.read_key().unwrap());
    let id = other.read_id().unwrap();
    other.read_complete = false;
    assert_eq!(other.read_id().unwrap(), id);
    assert_eq!(other.read_key().unwrap(), cached_statement_read_key(&id, &other.description).unwrap());
    for invalid in [String::new(), "A".repeat(64), "0".repeat(63), "0".repeat(65)] {
        other.origin = CachedRuntimeReadOrigin::NativeRead { read_id: invalid };
        assert!(!other.is_valid());
        assert!(other.read_key().is_err());
    }
}

#[test]
fn even_an_incomplete_body_cannot_declare_more_than_the_protocol_roster_limit() {
    let mut read = read();
    let limit = CollectionBudget::upper_limits().max_snapshot_rows;
    read.read_complete = false;
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut read.description.observation
    else {
        panic!()
    };
    header.records = limit;
    header.sources[0] = StateSourceCoverage::observed("native-plan-cache".into(), limit, false);
    assert!(read.is_valid(), "a bounded missing body retains the native count without allocating fake rows");
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut read.description.observation
    else {
        panic!()
    };
    header.records = limit + 1;
    header.sources[0] = StateSourceCoverage::observed("native-plan-cache".into(), limit + 1, false);
    assert!(!read.is_valid());
}

mod captured;
mod scan_namespace;

#[test]
fn cached_statement_keys_keep_the_original_namespace_and_require_the_sql_server_database() {
    let read = read();
    let id = read.read_id().unwrap();
    let mut source = read.description;
    for dataset in [
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime)),
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)),
        SnapshotDataset::RetainedPlans,
    ] {
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
        snapshot.dataset = dataset;
        let wire = serde_json::to_vec(&(
            "native-cached-statement-read-v1",
            &id,
            &source.target,
            &source.partition,
            &source.source,
            &source.continuity,
            dataset,
            culprit_protocol::canonical_time(&snapshot.observed_from).unwrap(),
            culprit_protocol::canonical_time(&snapshot.observed_until).unwrap(),
            &snapshot.sources,
        ))
        .unwrap();
        assert_eq!(cached_statement_read_key(&id, &source).unwrap(), digest(&wire));
    }
    source.target = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        "owned-db",
        "owned.invalid",
        5432,
        None,
    )
    .into();
    source.partition = SourcePartition::Target;
    assert!(source.partition_is_consistent());
    assert!(source.observation.snapshot().unwrap().is_valid());
    assert!(cached_statement_read_key(&id, &source).is_err());
}
