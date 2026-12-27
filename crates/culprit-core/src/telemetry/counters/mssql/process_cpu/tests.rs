use crate::telemetry::{
    CollectionDescription, ExportedRecord, SnapshotDataset, SourceObservation, StateSnapshotDescription,
    TelemetryRecord,
};
use culprit_model::native_counters::{CounterNature, CounterUnit};
use culprit_model::plan::digest;
use culprit_model::runtime_measurement::MeasurementValue;
use culprit_model::{CaptureIdentity, NativeIdentity, SourceContinuity, StateSourceCoverage};
use culprit_mssql::resources::sample::ResourceSample;
use culprit_mssql::resources::{
    instance::INSTANCE_RESOURCES_SOURCE,
    processor::{MSSQL_PROCESS_CPU_OBJECT, MssqlProcessCpuPoint},
};
use culprit_mssql::test_support::process_cpu::original;
use culprit_protocol::{NativeReadContext, SourcePartition};

#[test]
fn process_cpu_totals_cannot_become_portable_by_changing_their_kind() {
    let (_, mut sample) = original();
    sample.identity.qualifiers.insert("kind".into(), "generic-counter".into());
    assert!(MssqlProcessCpuPoint::from_sample(&sample).is_err());
    assert!(
        crate::Observation::from_counters(
            culprit_mssql::resources::processor::PROCESSOR_TOPOLOGY_SOURCE,
            sample.clone()
        )
        .is_err()
    );
    let mut renamed = sample.clone();
    renamed.identity.qualifiers.remove("native_object");
    assert!(crate::Observation::from_counters("independent", renamed.clone()).is_err());
    renamed.counters.clear();
    assert!(
        crate::Observation::from_counters(culprit_mssql::resources::processor::PROCESSOR_TOPOLOGY_SOURCE, renamed)
            .is_err()
    );
    sample.counters.clear();
    assert!(crate::Observation::from_counters("independent", sample).is_err());
}

#[test]
fn a_process_read_cannot_ignore_an_additional_unverified_acquisition_identity() {
    let (context, sample) = original();
    let row = crate::Observation::from_counters(culprit_mssql::resources::processor::PROCESSOR_TOPOLOGY_SOURCE, sample)
        .unwrap();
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
        assert!(
            crate::Observation::from_counters(culprit_mssql::resources::processor::PROCESSOR_TOPOLOGY_SOURCE, bad)
                .is_err(),
            "case {case}"
        );
    }
}

#[test]
fn original_raw_export_refuses_another_source_even_with_matching_coverage_and_a_changed_process_epoch() {
    let roster = culprit_portable_roster::builtin_roster();
    let (context, sample) = original();
    let row = crate::Observation::from_counters(culprit_mssql::resources::processor::PROCESSOR_TOPOLOGY_SOURCE, sample)
        .unwrap();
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
            sources: vec![StateSourceCoverage::collected(
                culprit_mssql::resources::processor::PROCESSOR_TOPOLOGY_SOURCE.into(),
                records,
            )],
        }),
    }
}

fn topology_report(rows: &[crate::Observation]) -> culprit_model::Result<()> {
    let mut source = operational_source(original().0, rows.len() as u32);
    // Such a read asks for the server too. This one learned nothing about it.
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
    snapshot.sources.push(StateSourceCoverage::unavailable(
        INSTANCE_RESOURCES_SOURCE.into(),
        culprit_model::ErrorCode::PermissionDenied,
        None,
    ));
    let report = crate::test_support::instance_report(&source, rows, true)?;
    assert!(report.process_cpu.is_some());
    Ok(())
}

fn topology_rows() -> Vec<crate::Observation> {
    let topology = culprit_mssql::resources::processor::Topology::new(8, 4, 2, Some(original().1)).unwrap();
    let sample = |key, body| {
        crate::Observation::sample(culprit_mssql::resources::processor::PROCESSOR_TOPOLOGY_SOURCE, key, body)
    };
    let gauges = topology.gauges().into_iter();
    let gauges = gauges.map(|gauge| sample(gauge.key.clone(), crate::ObservationBody::CounterSample(gauge)));
    let cpu = topology.cpu_counters().unwrap().clone();
    let cpu = sample(cpu.key().unwrap(), crate::ObservationBody::CounterSet(Box::new(cpu)));
    let rows: Vec<_> = gauges.chain([cpu]).collect();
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
