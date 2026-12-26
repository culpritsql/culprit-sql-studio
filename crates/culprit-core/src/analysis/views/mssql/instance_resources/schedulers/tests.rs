use crate::telemetry::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription};
use crate::{Pressure, SnapshotDraft as Snapshot};
use culprit_model::MeasurementScope;
use culprit_model::Result;
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    native_counters::{NativeCounterSample, NativeCounterSet},
    runtime_measurement::MeasurementValue,
    time::SourceContinuity,
};
use culprit_model::{
    coverage::{SourceOutcome, SourceState},
    time::ResetMarker,
};
use culprit_mssql::resources::instance::{
    INSTANCE_RESOURCES_SOURCE,
    report::{SchedulerReport, snapshot::InstanceSnapshot},
};
use culprit_mssql::resources::{
    MSSQL_SCHEDULER_OBJECT, native_fields::MssqlNativeFieldKind, schedulers::MSSQL_SCHEDULER_FIELDS,
};
use culprit_protocol::{CollectionTarget, SourcePartition, own_scan::ScanMeasures};
use std::collections::BTreeMap;

fn schedulers(snapshot: &Snapshot) -> Result<Option<SchedulerReport>> {
    InstanceSnapshot {
        engine: &snapshot.server.engine,
        sources: &snapshot.sources,
        aggregate: None,
        counters: ScanMeasures::counters(snapshot),
    }
    .schedulers()
}

fn sample(id: u32) -> NativeCounterSet {
    let mut sample = NativeCounterSet {
        identity: NativeIdentity::new(id.to_string()).qualified("native_object", MSSQL_SCHEDULER_OBJECT),
        scope: MeasurementScope::Server,
        counters: vec![],
        properties: BTreeMap::new(),
        ratios: vec![],
        ratio_gaps: vec![],
    };
    for field in MSSQL_SCHEDULER_FIELDS {
        match field.kind {
            MssqlNativeFieldKind::Identity => (),
            MssqlNativeFieldKind::IntegerProperty | MssqlNativeFieldKind::BooleanProperty => {
                sample.properties.insert(field.name.into(), "0".into());
            }
            MssqlNativeFieldKind::TextProperty => {
                sample.properties.insert(field.name.into(), "HIDDEN ONLINE".into());
            }
            MssqlNativeFieldKind::UnqualifiedCounter { .. } => {
                sample.properties.insert(field.name.into(), "0".into());
            }
            MssqlNativeFieldKind::Counter { unit, nature } => sample.counters.push(NativeCounterSample {
                key: field.name.into(),
                value: MeasurementValue::count(if field.name == "work_queue_count" {
                    9_007_199_254_740_993
                } else {
                    0
                }),
                unit,
                nature,
                scope: MeasurementScope::Server,
                reset: ResetMarker::Unknown,
                native_object: MSSQL_SCHEDULER_OBJECT.into(),
                native_name: field.name.into(),
                native_instance: None,
                native_type: None,
            }),
        }
    }
    sample
}

fn source(rows: u32) -> CollectionDescription {
    let owner = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("private-scheduler-namespace"),
        native: NativeIdentity::new("private-scheduler-instance"),
    };
    CollectionDescription {
        target: CollectionTarget::Shared(owner.clone()),
        source: "shared-operational-state".into(),
        partition: SourcePartition::InstanceLocal { member: Some(owner), epoch: Some("private-process-epoch".into()) },
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: "2020-01-01T00:00:00Z".into(),
            observed_until: "2020-01-01T00:00:01Z".into(),
            records: rows,
            sources: vec![
                StateSourceCoverage::collected(culprit_mssql::read_sources::resources::SCHEDULERS.id.into(), rows),
                // Such a read asks for the server too. This one learned nothing about it.
                StateSourceCoverage::unavailable(
                    INSTANCE_RESOURCES_SOURCE.into(),
                    culprit_model::ErrorCode::PermissionDenied,
                    None,
                ),
            ],
        }),
    }
}

fn observation(sample: NativeCounterSet) -> crate::Observation {
    crate::Observation::from_counters(culprit_mssql::read_sources::resources::SCHEDULERS.id, sample).unwrap()
}

fn explain(source: &CollectionDescription, rows: &[crate::Observation], complete: bool) -> Result<SchedulerReport> {
    let report = crate::test_support::instance_report(source, rows, complete)?;
    Ok(*report.schedulers.expect("the read asked for the schedulers"))
}

#[test]
fn foreign_engine_scope_source_and_unordered_bounds_refuse_measured_scheduler_context() {
    explain(&source(1), &[observation(sample(0))], true).expect("nothing is wrong with the original");
    for mutation in ["engine", "scope", "source", "clock"] {
        let mut source = source(1);
        match mutation {
            "engine" => {
                let CollectionTarget::Shared(target) = &mut source.target else { panic!() };
                target.engine = culprit_portable_roster::engine_ids::POSTGRES;
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else {
                    panic!()
                };
                member.engine = culprit_portable_roster::engine_ids::POSTGRES;
            }
            "scope" => {
                let CollectionTarget::Shared(target) = &mut source.target else { panic!() };
                target.kind = SharedResourceKind::Pool;
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else {
                    panic!()
                };
                member.kind = SharedResourceKind::Pool;
            }
            "source" => {
                let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
                    &mut source.observation
                else {
                    panic!()
                };
                header.sources[0].source = "other-source".into();
            }
            "clock" => {
                let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
                    &mut source.observation
                else {
                    panic!()
                };
                header.observed_until = "2019-01-01T00:00:00Z".into();
            }
            _ => unreachable!(),
        }
        assert!(explain(&source, &[observation(sample(0))], true).is_err(), "{mutation}");
    }
}

#[test]
fn ordinary_snapshot_rows_have_no_invented_native_read_interval_and_a_shared_scan_says_the_same() {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!("../../../../../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.pressure = Some(Pressure {
        native: crate::waits::PressureNative { resource_counters: Some(vec![sample(0)]), ..Default::default() },
        ..Default::default()
    });
    snapshot.sources.retain(|source| source.source != culprit_mssql::read_sources::resources::SCHEDULERS.id);
    snapshot.sources.push(SourceOutcome {
        source: culprit_model::SourceId::parse(culprit_mssql::read_sources::resources::SCHEDULERS.id)
            .expect("a valid source identifier"),
        state: SourceState::Collected,
        reason: None,
    });
    let report = schedulers(&snapshot).unwrap().unwrap();
    assert!(report.context.is_none() && report.read_complete.is_none() && report.native_rows.is_none());
    let shared = crate::test_support::shared(&snapshot);
    let kept = schedulers(&shared).unwrap().unwrap();
    assert!(serde_json::to_string(&shared).unwrap().contains("HIDDEN ONLINE"));
    assert_eq!(serde_json::to_value(kept).unwrap(), serde_json::to_value(report).unwrap());
}
