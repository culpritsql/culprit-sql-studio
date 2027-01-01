//! Controlled native facts test structural retention; the fixture issues no archive authentication.
use crate::telemetry::NativeDataset;
use crate::test_support::captured_labels;
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::own_reports::MssqlReportKind;
use culprit_mssql_portable::capture::LabelledSection;
use culprit_protocol::capture_history::MAX_RECORDED_OPERATIONAL_READS;
use culprit_protocol::captured_snapshot::{CapturedSnapshotOrigin, CapturedSnapshotPosition};
mod hyperscale_log_components;
use super::{
    CapturedOperationalRead, CollectionDescription, CollectionStop, RecordedOperationalRead, Result, TelemetryRecord,
};
use crate::telemetry::{ExportedRecord, SnapshotDataset, SourceObservation, StateSnapshotDescription};
use culprit_model::{
    CaptureIdentity, CaptureRevision, StateSourceCoverage, error::ErrorCode, error_detail::DeliveryProblem,
};
use culprit_model::{MeasurementScope, SectionStatus, coverage::SourceState};
use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity};
use culprit_model::{
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::digest,
    runtime_measurement::MeasurementValue,
};
use culprit_protocol::DiagnosticCaptureRef;
use culprit_protocol::{CollectionTarget, SourcePartition};

fn read() -> CapturedOperationalRead {
    let member = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("private-native-namespace"),
        native: NativeIdentity::new("private-instance-owner"),
    };
    let description = CollectionDescription {
        target: CollectionTarget::Shared(member.clone()),
        partition: SourcePartition::InstanceLocal {
            member: Some(member),
            epoch: Some("original-private-process-epoch".into()),
        },
        source: "original-private-operational-reader".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: "2026-11-18T12:00:00.000000001Z".into(),
            observed_until: "2026-11-18T12:00:00.000000009Z".into(),
            records: 3,
            sources: vec![
                StateSourceCoverage::collected(culprit_mssql::read_sources::resources::MEMORY_CLERKS.id.into(), 2),
                StateSourceCoverage::collected("unrelated-private-native-source".into(), 1),
            ],
        }),
    };
    let observations = (0..3)
        .map(|index| {
            let source = if index < 2 {
                culprit_mssql::read_sources::resources::MEMORY_CLERKS.id
            } else {
                "unrelated-private-native-source"
            };
            let sample = if index < 2 { memory_clerk(index) } else { unrelated_group() };
            crate::Observation::sample(
                source,
                sample.key().unwrap(),
                crate::ObservationBody::CounterSet(Box::new(sample)),
            )
        })
        .collect::<Vec<_>>();
    bind(description, observations, true)
}
fn memory_clerk(index: usize) -> NativeCounterSet {
    use culprit_mssql::resources::MSSQL_MEMORY_CLERK_OBJECT;
    let (kind, name) = ("MEMORYCLERK_SQLBUFFERPOOL", format!("private-native-group-{index}"));
    let mut identity = NativeIdentity::new(kind);
    identity.qualifiers = [
        ("native_object".into(), MSSQL_MEMORY_CLERK_OBJECT.into()),
        ("memory_node_id".into(), "0".into()),
        ("name_sha256".into(), digest(name.as_bytes())),
    ]
    .into();
    let properties = [
        ("type", kind.into()),
        ("name", name),
        ("memory_node_id", "0".into()),
        ("aggregation", "clerk-type-name-and-memory-node".into()),
    ];
    NativeCounterSet {
        identity,
        scope: MeasurementScope::Server,
        counters: vec![NativeCounterSample::gauge(
            "clerk_count",
            9_007_199_254_740_993,
            CounterUnit::Count,
            MeasurementScope::Server,
            MSSQL_MEMORY_CLERK_OBJECT,
            "COUNT_BIG(*)",
        )],
        ratios: vec![],
        ratio_gaps: vec![],
        properties: properties.map(|(key, value)| (key.into(), value)).into(),
    }
}
fn unrelated_group() -> NativeCounterSet {
    NativeCounterSet {
        identity: NativeIdentity::new("private-native-group-2"),
        scope: MeasurementScope::Server,
        counters: vec![NativeCounterSample::gauge(
            "exact-native-count",
            9_007_199_254_740_993,
            CounterUnit::Count,
            MeasurementScope::Server,
            "private-native-object",
            "private-native-column",
        )],
        ratios: vec![],
        ratio_gaps: vec![],
        properties: Default::default(),
    }
}
fn bind(
    description: CollectionDescription,
    observations: Vec<crate::Observation>,
    complete: bool,
) -> CapturedOperationalRead {
    let identity = CaptureIdentity {
        observation_id: "a".repeat(32),
        revision: Some(CaptureRevision { outbox_id: "b".repeat(32), owner_epoch: "3".into(), sequence: "4".into() }),
    };
    bind_original(description, observations, complete, identity)
}
fn bind_original(
    description: CollectionDescription,
    observations: Vec<crate::Observation>,
    complete: bool,
    identity: CaptureIdentity,
) -> CapturedOperationalRead {
    let roster = culprit_portable_roster::builtin_roster();
    let capture = DiagnosticCaptureRef {
        capture: identity.clone(),
        manifest_sha256: digest(b"original-immutable-manifest").into(),
        source_scope_id: description.captured_range().unwrap().scope_id,
    };
    let positions = observations
        .iter()
        .enumerate()
        .map(|(ordinal, row)| {
            let exported = ExportedRecord::new_in(
                &description,
                &identity,
                TelemetryRecord::Operational(row.clone()),
                crate::test_support::engine(&roster, &description.target.engine()),
            )
            .unwrap();
            CapturedSnapshotPosition::from_export(&exported, ordinal as u32).unwrap()
        })
        .collect();
    crate::telemetry::VerifiedOperationalRead::captured(description, capture, positions, observations, complete)
        .unwrap()
        .into_read()
}

#[test]
fn all_original_sources_positions_and_exact_values_survive_roundtrip_without_native_read_identity() {
    let original = read();
    assert!(original.is_valid());
    let bytes = serde_json::to_vec(&original).unwrap();
    let restored: CapturedOperationalRead = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(restored, original);
    assert_eq!(restored.observations.len(), 3);
    assert_eq!(
        restored.origin.positions.iter().map(|position| position.row_ordinal).collect::<Vec<_>>(),
        vec![0, 1, 2]
    );
    let refs = restored.captured_references().unwrap();
    assert_eq!(refs.len(), 3);
    assert!(refs.iter().all(|reference| reference.capture_ref() == original.origin.capture));
    let context = restored.context().unwrap();
    assert_eq!(context.target, original.description.target);
    assert_eq!(context.partition, original.description.partition);
    assert_eq!(context.observed_from, "2026-11-18T12:00:00.000000001Z");
    assert_eq!(restored.source_coverage(culprit_mssql::read_sources::resources::MEMORY_CLERKS.id).unwrap().records, 2);
    assert!(captured_labels(MssqlReportKind::MemoryClerks, &restored).is_ok());
    assert!(!String::from_utf8(bytes).unwrap().contains("native-read"));
    let crate::ObservationBody::CounterSet(sample) = &restored.observations[0].body else { panic!() };
    assert_eq!(sample.counters[0].value.integer(), Some(9_007_199_254_740_993));
}

/// A reader without the originals gets no digest at all. A copy with some of them isn't one that Culprit wrote.
#[test]
fn a_copy_without_its_digests_can_be_opened_and_one_with_some_of_them_can_not() {
    let original = read();
    let copy = culprit_model::advice_sql::for_any_reader(|| serde_json::to_value(&original)).unwrap();
    let opened = |copy: &serde_json::Value| serde_json::from_value::<CapturedOperationalRead>(copy.clone()).unwrap();
    let read = opened(&copy);
    assert!(read.is_valid());
    let references = read.captured_references().unwrap();
    assert_eq!(references.len(), 3);
    assert!(references.iter().all(|reference| reference.can_be_opened() && !reference.is_valid()));

    let whole = serde_json::to_value(&original).unwrap();
    for digest in ["/origin/capture/manifest_sha256", "/origin/source_sha256", "/origin/positions/1/payload_sha256"] {
        let mut half = copy.clone();
        let known = whole.pointer(digest).unwrap();
        assert_ne!(half.pointer(digest), Some(known), "{digest} is withheld");
        *half.pointer_mut(digest).unwrap() = known.clone();
        assert!(!opened(&half).is_valid(), "{digest}");
    }
    let mut twice = copy;
    *twice.pointer_mut("/origin/positions/1/row_ordinal").unwrap() = 0.into();
    assert!(!opened(&twice).is_valid(), "two rows can't have one place");
}

#[test]
fn checking_all_operational_rows_looks_up_no_policy_for_each_row() {
    use culprit_model::lookup_observer::observe_policy;
    use culprit_protocol::captured_snapshot::CapturedPopulation;

    let original = read();
    assert!(original.observations.len() > 1);
    let (result, _, native, _) =
        observe_policy(|| original.description.validate_population(&original.observations, original.read_complete));
    result.unwrap();
    assert_eq!(native, 0);
}

#[test]
fn extracting_the_original_for_editing_requires_fresh_verification() {
    let verified = read().verify().unwrap();
    assert_eq!(verified.as_read().observations.len(), 3);
    let mut edited = verified.into_read();
    let crate::ObservationBody::CounterSet(sample) = &mut edited.observations[0].body else { panic!() };
    sample.counters[0].value = MeasurementValue::count(9_007_199_254_740_994);
    assert_eq!(edited.verify().unwrap_err().detail, CollectionStop::InvalidPage.error().detail);
}

#[test]
fn a_filtered_body_cannot_claim_complete_and_a_partial_body_preserves_original_ordinals_and_counts() {
    let mut partial = read();
    partial.observations.remove(1);
    partial.origin.positions.remove(1);
    assert!(!partial.is_valid());
    partial.read_complete = false;
    assert!(partial.is_valid());
    assert_eq!(partial.description.observation.snapshot().unwrap().records, 3);
    assert_eq!(partial.source_coverage(culprit_mssql::read_sources::resources::MEMORY_CLERKS.id).unwrap().records, 2);
    assert_eq!(
        partial.captured_references().unwrap().iter().map(|row| row.row_ordinal).collect::<Vec<_>>(),
        vec![0, 2]
    );
    assert!(captured_labels(MssqlReportKind::MemoryClerks, &partial).is_ok());
}

#[test]
fn changed_descriptor_or_proof_cannot_rebind_original_rows() {
    for field in [
        "target",
        "member",
        "epoch",
        "clock",
        "coverage",
        "source",
        "manifest",
        "capture",
        "source_digest",
        "ordinal",
        "position_digest",
    ] {
        let mut changed = read();
        match field {
            "target" => {
                let CollectionTarget::Shared(resource) = &mut changed.description.target else { panic!() };
                resource.native.id = "different-owner".into();
            }
            "member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut changed.description.partition
                else {
                    panic!()
                };
                member.native.id = "different-member".into();
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut changed.description.partition else { panic!() };
                *epoch = Some("changed-process".into());
            }
            "clock" => {
                let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
                    &mut changed.description.observation
                else {
                    panic!()
                };
                header.observed_until = "2026-11-18T12:00:00.000000010Z".into();
            }
            "coverage" => {
                let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
                    &mut changed.description.observation
                else {
                    panic!()
                };
                header.sources[0] = StateSourceCoverage::observed(
                    culprit_mssql::read_sources::resources::MEMORY_CLERKS.id.into(),
                    2,
                    false,
                );
            }
            "source" => changed.description.source = "replacement-reader".into(),
            "manifest" => changed.origin.capture.manifest_sha256 = "invalid-manifest-digest".into(),
            "capture" => changed.origin.capture.capture.revision.as_mut().unwrap().sequence = "5".into(),
            "source_digest" => changed.origin.source_sha256 = digest(b"other-descriptor").into(),
            "ordinal" => changed.origin.positions[0].row_ordinal = 3,
            "position_digest" => changed.origin.positions[0].payload_sha256 = digest(b"other-original-row").into(),
            _ => unreachable!(),
        }
        assert!(!changed.is_valid(), "{field}");
        assert!(changed.captured_references().is_err(), "{field}");
    }
}

#[test]
fn rejected_original_positions_distinguish_the_rule_and_keep_the_shared_error() {
    let original = read();
    let mut wrong_ordinal = original.clone();
    wrong_ordinal.origin.positions[0].row_ordinal = u32::MAX;
    let ordinal_error = wrong_ordinal.captured_references().unwrap_err();
    let ordinal_locator = ordinal_error.diagnostic().unwrap().locator_in_test().unwrap();
    let (module, line) = ordinal_locator.rsplit_once(':').unwrap();
    assert_eq!(module, "culprit_protocol::captured_snapshot");
    assert!(line.parse::<u32>().unwrap() > 0);

    let mut wrong_digest = original;
    wrong_digest.origin.positions[0].payload_sha256 = digest(b"other-original-row").into();
    let digest_error = wrong_digest.captured_references().unwrap_err();
    assert_eq!(
        digest_error.diagnostic().unwrap().locator_in_test(),
        Some("telemetry.captured_snapshot.payload_digest")
    );

    let original_error = serde_json::to_value(CollectionStop::InvalidPage.error()).unwrap();
    for error in [ordinal_error, digest_error] {
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
        assert_eq!(serde_json::to_value(error).unwrap(), original_error);
    }
}

#[test]
fn undeclared_duplicate_or_changed_native_rows_are_refused_without_repair() {
    for field in ["source", "key", "body", "duplicate-row", "duplicate-position", "missing-position"] {
        let mut changed = read();
        match field {
            "source" => changed.observations[0].source = "undeclared-source".into(),
            "key" => changed.observations[0].key = digest(b"another-row"),
            "body" => {
                let crate::ObservationBody::CounterSet(sample) = &mut changed.observations[0].body else { panic!() };
                sample.counters[0].value = MeasurementValue::count(9_007_199_254_740_994);
            }
            "duplicate-row" => changed.observations[1] = changed.observations[0].clone(),
            "duplicate-position" => changed.origin.positions[1].row_ordinal = 0,
            "missing-position" => {
                changed.origin.positions.pop();
            }
            _ => unreachable!(),
        }
        assert!(!changed.is_valid(), "{field}");
        assert!(changed.captured_references().is_err(), "{field}");
    }
}

#[test]
fn native_partial_unavailable_and_unknown_member_are_independent_from_body_completion() {
    let mut original = read();
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
        &mut original.description.observation
    else {
        panic!()
    };
    header.sources[0] =
        StateSourceCoverage::observed(culprit_mssql::read_sources::resources::MEMORY_CLERKS.id.into(), 2, false);
    let partial = bind(original.description, original.observations, true);
    assert_eq!(captured_labels(MssqlReportKind::MemoryClerks, &partial).unwrap().header.status, SectionStatus::Partial);
    assert!(partial.read_complete);
    let mut description = partial.description;
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut description.observation
    else {
        panic!()
    };
    header.sources[0] = StateSourceCoverage::unavailable(
        culprit_mssql::read_sources::resources::MEMORY_CLERKS.id.into(),
        ErrorCode::PermissionDenied,
        None,
    );
    header.records = 1;
    description.partition = SourcePartition::InstanceLocal { member: None, epoch: None };
    assert!(
        !description.partition_is_consistent(),
        "an unidentified member cannot preserve complete coverage for another declared native source"
    );
    assert!(description.captured_range().is_err());
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut description.observation
    else {
        panic!()
    };
    header.sources[1] = StateSourceCoverage::observed(header.sources[1].source.clone(), 1, false);
    let unavailable = bind(description, vec![partial.observations[2].clone()], true);
    assert_eq!(
        captured_labels(MssqlReportKind::MemoryClerks, &unavailable).unwrap().header.status,
        SectionStatus::Unavailable
    );
    assert!(!unavailable.context().unwrap().has_qualified_local_owner());
    assert!(unavailable.read_complete, "all original selected bodies remain retained despite partial native scope");
    let header = unavailable.description.observation.snapshot().unwrap();
    assert_eq!(header.sources[1].state, SourceState::Partial);
    assert!(!header.sources[1].complete_scope);
    assert_eq!(header.sources[1].records, 1);
    assert_eq!(header.records, 1);
}

#[test]
fn generic_operational_capture_is_not_a_clerk_read_when_scope_dataset_or_family_differs() {
    let target = read().description.target;
    assert!(culprit_mssql::resources::memory_clerks::owns_population(&target, None));
    let CollectionTarget::Shared(mut foreign) = target else { panic!() };
    foreign.engine = culprit_portable_roster::engine_ids::POSTGRES;
    assert!(!culprit_mssql::resources::memory_clerks::owns_population(&CollectionTarget::Shared(foreign), None));

    for change in ["dataset", "database", "no-clerk-source"] {
        let original = read();
        let mut description = original.description;
        let mut observations = original.observations;
        match change {
            "dataset" => {
                let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
                    &mut description.observation
                else {
                    panic!()
                };
                header.dataset = SnapshotDataset::Settings;
            }
            "database" => {
                description.target = culprit_model::identity::DatabaseIdentity::server(
                    culprit_portable_roster::engine_ids::MSSQL,
                    "app",
                    "reader.invalid",
                    1433,
                    None,
                )
                .into();
                description.partition = SourcePartition::Target;
            }
            "no-clerk-source" => {
                let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
                    &mut description.observation
                else {
                    panic!()
                };
                header.sources.remove(0);
                header.records = 1;
                observations.drain(..2);
            }
            _ => unreachable!(),
        }
        if change == "dataset" {
            let origin =
                CapturedSnapshotOrigin::captured(&description, original.origin.capture, original.origin.positions)
                    .unwrap();
            assert!(!CapturedOperationalRead { origin, description, observations, read_complete: true }.is_valid());
        } else {
            let other = bind(description, observations, true);
            assert!(other.is_valid());
            assert!(captured_labels(MssqlReportKind::MemoryClerks, &other).is_err());
        }
    }
}

#[test]
fn the_generic_carrier_preserves_other_operational_snapshot_domains_without_granting_clerk_semantics() {
    for dataset in [
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::QueryCompilation)),
        SnapshotDataset::StatementCounters,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace)),
    ] {
        let original = read();
        let mut description = original.description;
        let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut description.observation
        else {
            panic!()
        };
        header.dataset = dataset;
        header.records = 0;
        header.sources =
            vec![StateSourceCoverage::unavailable("declared-native-family".into(), ErrorCode::PermissionDenied, None)];
        let retained = bind(description, vec![], true);
        assert!(retained.is_valid());
        assert!(retained.read_complete);
        assert_eq!(retained.description.observation.snapshot().unwrap().dataset, dataset);
        assert_eq!(retained.source_coverage("declared-native-family").unwrap().state, SourceState::Unavailable);
        assert!(
            captured_labels(MssqlReportKind::MemoryClerks, &retained).is_err(),
            "a shared physical stream does not grant another report family"
        );
    }
}

fn sequence_sample(source: &str, key: String) -> crate::Observation {
    use culprit_model::resources::SequenceCapacity;
    crate::Observation::sample(
        source,
        key,
        crate::ObservationBody::Sequence(SequenceCapacity {
            name: "order_no".into(),
            table: None,
            current: "5".into(),
            increment: "1".into(),
            minimum: "1".into(),
            maximum: "100".into(),
            cycles: false,
            allocated: true,
        }),
    )
}

#[test]
fn sequence_samples_require_an_operational_or_sequence_population_on_export_and_replay() {
    let owner = hyperscale_log_components::component_read();
    let mut description = owner.description.clone();
    let source = crate::source_id::SEQUENCE_CAPACITY;
    description.source = source.into();
    let roster = culprit_portable_roster::builtin_roster();
    let engine = crate::test_support::engine(&roster, &description.target.engine());
    let record = TelemetryRecord::Operational(sequence_sample(source, "order_no".into()));
    assert!(record.is_valid());
    for (dataset, supported) in [
        (SnapshotDataset::Operational, true),
        (SnapshotDataset::Sequences, true),
        (SnapshotDataset::StatementCounters, false),
        (SnapshotDataset::Tables, false),
        (SnapshotDataset::Indexes, false),
        (SnapshotDataset::Statistics, false),
        (SnapshotDataset::Cleanup, false),
    ] {
        let SourceObservation::Snapshot { snapshot, .. } = &mut description.observation else { panic!() };
        snapshot.dataset = dataset;
        snapshot.records = 1;
        snapshot.sources = vec![StateSourceCoverage::collected(source.into(), 1)];
        assert!(description.partition_is_consistent(), "{dataset:?}");
        let exported = ExportedRecord::new_in(&description, &owner.origin.capture.capture, record.clone(), engine);
        assert_eq!(exported.is_ok(), supported, "export {dataset:?}");
        assert_eq!(record.validate_retained_native_row(&description).is_ok(), supported, "replay {dataset:?}");
    }
}

#[test]
fn an_unrelated_sample_cannot_borrow_a_native_snapshot_source_or_dataset() {
    use culprit_mssql::catalog::capture::INDEX_OPERATIONS_SOURCE;
    use culprit_mssql::resources::hyperscale_log_components::HYPERSCALE_LOG_COMPONENTS_SOURCE;
    use culprit_protocol::captured_snapshot::CapturedPopulation;

    let database = hyperscale_log_components::component_read();
    let shared = read();
    let roster = culprit_portable_roster::builtin_roster();
    let original = &database.observations[0];
    for (dataset, source, owner) in [
        (MssqlDataset::HyperscaleLogComponents, HYPERSCALE_LOG_COMPONENTS_SOURCE, &database),
        (MssqlDataset::QueryCompilation, culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id, &database),
        (MssqlDataset::PlanCacheSummary, culprit_mssql::read_sources::query_store::PLAN_CACHE_USE.id, &database),
        (MssqlDataset::MissingIndexes, culprit_mssql::read_sources::catalog::MISSING_INDEXES.id, &database),
        (MssqlDataset::IndexOperations, INDEX_OPERATIONS_SOURCE, &database),
        (MssqlDataset::MemoryFailures, culprit_mssql::read_sources::resources::MEMORY_FAILURES.id, &shared),
    ] {
        let mut description = owner.description.clone();
        let SourceObservation::Snapshot { snapshot, .. } = &mut description.observation else { panic!() };
        snapshot.dataset = SnapshotDataset::Native(NativeDataset::Mssql(dataset));
        snapshot.records = 1;
        snapshot.sources = vec![StateSourceCoverage::observed(source.into(), 1, false)];
        description.source = source.into();
        description.validate_population(std::iter::empty::<&crate::Observation>(), false).unwrap();
        let unrelated = sequence_sample(source, original.key.clone());
        assert!(unrelated.is_valid());
        assert!(description.validate_population([&unrelated], true).is_err(), "{dataset:?} admitted a sequence");
        let record = TelemetryRecord::Operational(unrelated);
        let engine = crate::test_support::engine(&roster, &description.target.engine());
        assert!(
            ExportedRecord::new_in(&description, &owner.origin.capture.capture, record.clone(), engine).is_err(),
            "{dataset:?}"
        );
        assert!(record.validate_retained_native_row(&description).is_err(), "{dataset:?}");
    }
}

#[test]
fn a_shared_scan_keeps_a_captured_read_and_the_live_counters_beside_it() {
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    let live = NativeCounterSet {
        identity: NativeIdentity::new("independent-live-counter"),
        scope: MeasurementScope::Server,
        counters: vec![NativeCounterSample::gauge(
            "live-count",
            17,
            CounterUnit::Count,
            MeasurementScope::Server,
            "other live object",
            "other live column",
        )],
        ratios: vec![],
        ratio_gaps: vec![],
        properties: Default::default(),
    };
    snapshot.pressure.get_or_insert_with(Default::default).native.resource_counters = Some(vec![live]);
    culprit_mssql::facts::scan::set_saved_section(&mut snapshot, LabelledSection::MemoryClerks, Some(Box::new(read())))
        .unwrap();
    let shared = crate::test_support::shared(&snapshot);
    let live = |snapshot: &crate::SnapshotDraft| {
        serde_json::to_value(&snapshot.pressure.as_ref().unwrap().native.resource_counters).unwrap()
    };
    assert_eq!(live(&shared), live(&snapshot));
    assert_eq!(
        culprit_mssql::facts::scan::saved_section(&shared, LabelledSection::MemoryClerks),
        culprit_mssql::facts::scan::saved_section(&snapshot, LabelledSection::MemoryClerks)
    );
}

#[test]
fn counters_only_projection_never_includes_captured_proof_or_rows() {
    let mut snap: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    culprit_mssql::facts::scan::set_saved_section(&mut snap, LabelledSection::MemoryClerks, Some(Box::new(read())))
        .unwrap();
    let encoded = serde_json::to_string(&snap.counters_summary()).unwrap();
    for private in ["memory_clerks", "origin", "source_sha256", "original-private", "private-native-group"] {
        assert!(!encoded.contains(private), "{private}");
    }
}

#[test]
fn a_numeric_equality_cannot_substitute_different_bytes_in_an_unrelated_original_row() {
    let mut original = read();
    let crate::ObservationBody::CounterSet(sample) = &mut original.observations[2].body else { panic!() };
    sample.counters[0].value = MeasurementValue::Real(0.0);
    let original = bind(original.description, original.observations, true);
    let mut changed = original.clone();
    let crate::ObservationBody::CounterSet(sample) = &mut changed.observations[2].body else { panic!() };
    sample.counters[0].value = MeasurementValue::Real(-0.0);
    assert_eq!(changed.observations, original.observations);
    assert!(changed.observations[2].is_valid());
    let receipt = &original.captured_references().unwrap()[2];
    let row = |read: &CapturedOperationalRead| TelemetryRecord::Operational(read.observations[2].clone());
    receipt.validate_canonical_record(&original.description, &row(&original)).unwrap();
    assert!(receipt.validate_canonical_record(&changed.description, &row(&changed)).is_err());
    assert!(!changed.is_valid());
    assert!(changed.captured_references().is_err());
}

#[test]
fn captured_origin_has_no_native_read_fallback_or_unknown_proof_fields() {
    let original = serde_json::to_value(read()).unwrap();
    for field in ["read_id", "kind", "unknown_proof"] {
        let mut changed = original.clone();
        changed["origin"][field] = serde_json::Value::String(digest(b"invented-native-read"));
        assert!(serde_json::from_value::<CapturedOperationalRead>(changed).is_err(), "{field}");
    }
    let mut changed = original;
    changed["origin"]["positions"][0]["stream"] = serde_json::Value::String("activity-observations".into());
    assert!(serde_json::from_value::<CapturedOperationalRead>(changed).is_err());
}

fn another_capture(original: &CapturedOperationalRead, ordinal: usize) -> CapturedOperationalRead {
    let mut identity = original.origin.capture.capture.clone();
    identity.observation_id = format!("{ordinal:032x}");
    bind_original(original.description.clone(), original.observations.clone(), original.read_complete, identity)
}
fn conflicting_original(original: &CapturedOperationalRead) -> CapturedOperationalRead {
    let mut observations = original.observations.clone();
    let crate::ObservationBody::CounterSet(counters) = &mut observations[0].body else {
        panic!("native gauge fixture")
    };
    counters.counters[0] = NativeCounterSample::gauge(
        "exact-native-count",
        17,
        CounterUnit::Count,
        MeasurementScope::Server,
        "private-native-object",
        "private-native-column",
    );
    bind_original(
        original.description.clone(),
        observations,
        original.read_complete,
        original.origin.capture.capture.clone(),
    )
}

#[test]
fn replay_deduplicates_exact_originals_after_json_without_merging_distinct_captures_or_unavailable_markers() {
    let first = read();
    let second = another_capture(&first, 1);
    assert!(first.is_valid() && second.is_valid());
    let mut originals = vec![
        RecordedOperationalRead::Captured { read: Box::new(first.clone()) },
        RecordedOperationalRead::Unavailable { reason: culprit_model::message!("view.table_memory.invalid") },
        RecordedOperationalRead::Captured { read: Box::new(second) },
        RecordedOperationalRead::Captured { read: Box::new(first.clone()) },
        RecordedOperationalRead::Unavailable { reason: culprit_model::message!("view.table_memory.invalid") },
    ];
    let before = serde_json::to_vec(&originals).unwrap();
    originals = serde_json::from_slice(&before).unwrap();
    let entries = RecordedOperationalRead::replay(&originals).into_iter().collect::<Result<Vec<_>>>().unwrap();
    assert_eq!(entries.len(), 4);
    for (record, expected) in entries.into_iter().zip([0, 1, 2, 4]) {
        assert!(std::ptr::eq(record, &originals[expected]));
    }
    RecordedOperationalRead::append(&mut originals, Box::new(first)).unwrap();
    assert_eq!(serde_json::to_vec(&originals).unwrap(), before);
}

#[test]
fn both_orders_of_same_original_contradiction_withdraw_every_copy_and_append_cannot_choose_a_survivor() {
    let first = read();
    let conflicting = conflicting_original(&first);
    assert!(first.is_valid() && conflicting.is_valid());
    assert_ne!(first, conflicting);
    for (left, right) in [(first.clone(), conflicting.clone()), (conflicting, first.clone())] {
        let mut originals = vec![
            RecordedOperationalRead::Captured { read: Box::new(left.clone()) },
            RecordedOperationalRead::Captured { read: Box::new(left) },
            RecordedOperationalRead::Captured { read: Box::new(right) },
        ];
        let before = originals.clone();
        let entries = RecordedOperationalRead::replay(&originals);
        assert_eq!(entries.len(), 1);
        assert!(matches!(
            entries[0].as_ref().unwrap_err().detail,
            Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Conflict))
        ));
        let error = RecordedOperationalRead::append(&mut originals, Box::new(first.clone())).unwrap_err();
        assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Conflict)));
        assert_eq!(originals, before);
        // Other original identities remain independent of this refusal.
        RecordedOperationalRead::append(&mut originals, Box::new(another_capture(&first, 1))).unwrap();
        let entries = RecordedOperationalRead::replay(&originals);
        assert!(entries[0].is_err());
        assert!(std::ptr::eq(*entries[1].as_ref().unwrap(), &originals[3]));
    }
}

#[test]
fn replay_finds_a_contradiction_beyond_display_limit_without_erasing_overflow_originals() {
    let first = read();
    let mut originals = vec![RecordedOperationalRead::Captured { read: Box::new(first.clone()) }];
    for ordinal in 1..=MAX_RECORDED_OPERATIONAL_READS {
        originals.push(RecordedOperationalRead::Captured { read: Box::new(another_capture(&first, ordinal)) });
    }
    originals.push(RecordedOperationalRead::Captured { read: Box::new(conflicting_original(&first)) });
    let before = serde_json::to_vec(&originals).unwrap();
    let entries = RecordedOperationalRead::replay(&originals);
    assert_eq!(entries.len(), MAX_RECORDED_OPERATIONAL_READS + 1);
    assert!(entries[0].is_err(), "the visible prefix cannot lend a measured conflicting original");
    for record in entries.into_iter().filter_map(Result::ok) {
        let RecordedOperationalRead::Captured { read: selected } = record else { panic!() };
        assert_ne!(selected.origin.capture.capture, first.origin.capture.capture);
    }
    assert_eq!(serde_json::to_vec(&originals).unwrap(), before);
}
