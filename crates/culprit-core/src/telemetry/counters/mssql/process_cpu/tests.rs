use crate::telemetry::{
    CollectionDescription, ExportedRecord, SnapshotDataset, SourceObservation, StateSnapshotDescription,
    TelemetryRecord,
};
use culprit_model::{
    CaptureIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity, StateSourceCoverage,
};
use culprit_model::{
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::digest,
    runtime_measurement::MeasurementValue,
};
use culprit_mssql::resources::processor::{
    MSSQL_PROCESS_CPU_COUNTERS, MSSQL_PROCESS_CPU_KIND, MSSQL_PROCESS_CPU_OBJECT, MssqlProcessCpuPoint,
};
use culprit_mssql::resources::sample::ResourceSample;
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};

fn original() -> (NativeReadContext, NativeCounterSet) {
    let owner = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("native-machine"),
        native: NativeIdentity::new("native-instance"),
    };
    let epoch = digest(b"original-process");
    let context = NativeReadContext {
        target: CollectionTarget::Shared(owner.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(owner.clone()), epoch: Some(epoch.clone()) },
        observed_from: "2020-01-01T11:59:59Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        database_writable: None,
    };
    let sample = NativeCounterSet {
        identity: NativeIdentity::new("42")
            .qualified("kind", MSSQL_PROCESS_CPU_KIND)
            .qualified("native_object", MSSQL_PROCESS_CPU_OBJECT)
            .qualified("instance_id", owner.telemetry_id().unwrap())
            .qualified("instance_epoch", &epoch),
        scope: culprit_model::MeasurementScope::Server,
        counters: MSSQL_PROCESS_CPU_COUNTERS
            .into_iter()
            .zip([9_007_199_254_740_993, 0])
            .map(|(name, value)| NativeCounterSample {
                key: name.into(),
                value: MeasurementValue::count(value),
                unit: CounterUnit::Milliseconds,
                nature: CounterNature::Cumulative,
                scope: culprit_model::MeasurementScope::Server,
                reset: culprit_model::time::ResetMarker::Generation(epoch.clone()),
                native_object: MSSQL_PROCESS_CPU_OBJECT.into(),
                native_name: name.into(),
                native_instance: None,
                native_type: None,
            })
            .collect(),
        ratios: vec![],
        ratio_gaps: vec![],
        properties: [
            ("observed_at".into(), "2020-01-01T12:00:00Z".into()),
            ("started_at_ticks".into(), "100".into()),
            ("sample_ms_ticks".into(), "500".into()),
        ]
        .into(),
    };
    (context, sample)
}

#[test]
fn exact_process_totals_zero_and_unknown_roundtrip_without_a_cpu_percentage() {
    let (context, sample) = original();
    let sample: NativeCounterSet = serde_json::from_slice(&serde_json::to_vec(&sample).unwrap()).unwrap();
    let point = MssqlProcessCpuPoint::from_original(&sample, &context).unwrap();
    assert_eq!((point.user_ms(), point.kernel_ms()), (Some(9_007_199_254_740_993), Some(0)));
    let mut unknown = sample.clone();
    unknown.counters.clear();
    let point = MssqlProcessCpuPoint::from_original(&unknown, &context).unwrap();
    assert_eq!((point.user_ms(), point.kernel_ms()), (None, None));
    assert!(sample.counters.iter().all(|value| value.unit == CounterUnit::Milliseconds));
}

#[test]
fn process_cpu_totals_cannot_become_portable_by_changing_their_kind() {
    let (_, mut sample) = original();
    sample.identity.qualifiers.insert("kind".into(), "generic-counter".into());
    assert!(MssqlProcessCpuPoint::from_sample(&sample).is_err());
    assert!(crate::Observation::from_counters(crate::source_id::PROCESSOR_TOPOLOGY, sample.clone()).is_err());
    let mut renamed = sample.clone();
    renamed.identity.qualifiers.remove("native_object");
    assert!(crate::Observation::from_counters("independent", renamed.clone()).is_err());
    renamed.counters.clear();
    assert!(crate::Observation::from_counters(crate::source_id::PROCESSOR_TOPOLOGY, renamed).is_err());
    sample.counters.clear();
    assert!(crate::Observation::from_counters("independent", sample).is_err());
}

#[test]
fn a_process_read_cannot_ignore_an_additional_unverified_acquisition_identity() {
    let (context, sample) = original();
    let row = crate::Observation::from_counters(crate::source_id::PROCESSOR_TOPOLOGY, sample).unwrap();
    assert!(row.cpu_profile_row().unwrap().fits(&context));
    let unrelated = row.with_identity(NativeIdentity::new("other-process"));
    assert!(unrelated.cpu_profile_row().is_err());
    assert!(!unrelated.is_valid());
    let source = operational_source(context, 1);
    let roster = culprit_portable_roster::builtin_roster();
    let capture = CaptureIdentity { observation_id: "unrelated-cpu".into(), revision: None };
    assert!(
        ExportedRecord::new_in(
            &source,
            &capture,
            TelemetryRecord::Operational(unrelated),
            crate::test_support::engine(&roster, &source.target.engine())
        )
        .is_err()
    );
}

#[test]
fn changed_member_process_epoch_database_scope_and_outside_clock_cannot_borrow_original_authority() {
    let (context, sample) = original();
    let mut wrong_member = context.clone();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut wrong_member.partition else { panic!() };
    member.native.id = "other-instance".into();
    let mut restarted = context.clone();
    let SourcePartition::InstanceLocal { epoch, .. } = &mut restarted.partition else { panic!() };
    *epoch = Some(digest(b"restarted"));
    let mut old_clock = context.clone();
    old_clock.observed_until = "2020-01-01T11:59:59Z".into();
    for (name, invalid) in [("member", wrong_member), ("restart", restarted), ("clock", old_clock)] {
        assert!(MssqlProcessCpuPoint::from_original(&sample, &invalid).is_err(), "{name}");
    }
    let mut unknown = context.clone();
    unknown.partition = SourcePartition::Target;
    assert!(MssqlProcessCpuPoint::from_original(&sample, &unknown).is_err());
}

#[test]
fn wrong_units_gauge_reset_duplicate_negative_and_inverted_ticks_never_become_cpu_measurements() {
    let (_, sample) = original();
    for case in 0..7 {
        let mut bad = sample.clone();
        match case {
            0 => bad.counters[0].unit = CounterUnit::Ratio,
            1 => bad.counters[0].nature = CounterNature::Gauge,
            2 => bad.counters[0].reset = culprit_model::time::ResetMarker::Unknown,
            3 => bad.counters.push(bad.counters[0].clone()),
            4 => {
                let mut wire = serde_json::to_value(&bad).unwrap();
                wire["counters"][0]["value"]["value"] = serde_json::json!("-1");
                assert!(serde_json::from_value::<culprit_model::native_counters::NativeCounterSet>(wire).is_err());
                bad.counters[0].value = MeasurementValue::count(i64::MAX as u64 + 1);
            }
            5 => {
                bad.properties.insert("sample_ms_ticks".into(), "99".into());
            }
            6 => {
                bad.counters[0].key = "cpu-percent".into();
            }
            _ => unreachable!(),
        }
        assert!(MssqlProcessCpuPoint::from_sample(&bad).is_err(), "case {case}");
        assert!(crate::Observation::from_counters(crate::source_id::PROCESSOR_TOPOLOGY, bad).is_err(), "case {case}");
    }
}

#[test]
fn original_raw_export_refuses_another_source_even_with_matching_coverage_and_a_changed_process_epoch() {
    let roster = culprit_portable_roster::builtin_roster();
    let (context, sample) = original();
    let row = crate::Observation::from_counters(crate::source_id::PROCESSOR_TOPOLOGY, sample).unwrap();
    let source = operational_source(context, 1);
    let capture = CaptureIdentity { observation_id: "original-cpu-export".into(), revision: None };
    assert!(
        ExportedRecord::new_in(
            &source,
            &capture,
            TelemetryRecord::Operational(row.clone()),
            crate::test_support::engine(&roster, &source.target.engine())
        )
        .is_ok()
    );
    let mut foreign = source.clone();
    let SourcePartition::InstanceLocal { epoch, .. } = &mut foreign.partition else { panic!() };
    *epoch = Some(digest(b"other-native-process"));
    assert!(
        ExportedRecord::new_in(
            &foreign,
            &capture,
            TelemetryRecord::Operational(row.clone()),
            crate::test_support::engine(&roster, &foreign.target.engine())
        )
        .is_err()
    );
    let mut wrong_family = source;
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut wrong_family.observation
    else {
        panic!()
    };
    header.sources[0].source = "other-family".into();
    let mut row = row;
    row.source = "other-family".into();
    assert!(!row.is_valid());
    assert!(
        ExportedRecord::new_in(
            &wrong_family,
            &capture,
            TelemetryRecord::Operational(row),
            crate::test_support::engine(&roster, &wrong_family.target.engine())
        )
        .is_err()
    );
}

fn operational_source(context: NativeReadContext, records: u32) -> CollectionDescription {
    CollectionDescription {
        target: context.target,
        partition: context.partition,
        source: "shared-operational-state".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: context.observed_from,
            observed_until: context.observed_until,
            records,
            sources: vec![StateSourceCoverage::collected(crate::source_id::PROCESSOR_TOPOLOGY.into(), records)],
        }),
    }
}

fn topology_report(rows: &[crate::Observation]) -> culprit_model::Result<()> {
    let source = operational_source(original().0, rows.len() as u32);
    let population = culprit_protocol::captured_snapshot::VerifiedPopulation::bind(&source, rows, true)?;
    crate::telemetry::instance_operations(population)?
        .process_cpu()?
        .map(|_| ())
        .ok_or_else(|| culprit_protocol::CollectionStop::InvalidPage.error())
}

fn topology_rows() -> Vec<crate::Observation> {
    let topology = culprit_mssql::resources::processor::Topology::new(8, 4, 2, Some(original().1)).unwrap();
    let rows = crate::facts::mssql::bind_processor_topology(&topology).unwrap();
    topology_report(&rows).unwrap();
    rows
}

#[test]
fn topology_cannot_count_a_foreign_gauge_as_a_complete_original() {
    let mut rows = topology_rows();
    let crate::ObservationBody::CounterSample(gauge) = &mut rows[2].body else { panic!() };
    gauge.native_object = MSSQL_PROCESS_CPU_OBJECT.into();
    assert!(rows[2].is_valid());
    assert!(topology_report(&rows).is_err());
}

#[test]
fn topology_cannot_count_the_same_gauge_twice() {
    let mut rows = topology_rows();
    rows[2] = rows[1].clone();
    assert!(topology_report(&rows).is_err());
}
