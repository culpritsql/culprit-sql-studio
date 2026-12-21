use crate::telemetry::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription};
use crate::{Pressure, SnapshotDraft as Snapshot};
use culprit_model::Result;
use culprit_model::{MeasurementScope, t};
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
use culprit_mssql::resources::instance::report::SchedulerReport;
use culprit_mssql::resources::{
    MSSQL_SCHEDULER_OBJECT, native_fields::MssqlNativeFieldKind, schedulers::MSSQL_SCHEDULER_FIELDS,
};
use culprit_protocol::{CollectionTarget, SourcePartition};
use std::collections::BTreeMap;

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
            sources: vec![StateSourceCoverage::collected(crate::source_id::SCHEDULERS.into(), rows)],
        }),
    }
}

fn observation(sample: NativeCounterSet) -> crate::Observation {
    crate::Observation::from_counters(crate::source_id::SCHEDULERS, sample).unwrap()
}

fn explain(source: &CollectionDescription, rows: &[crate::Observation], complete: bool) -> Result<SchedulerReport> {
    let population = culprit_protocol::captured_snapshot::VerifiedPopulation::bind(source, rows, complete)?;
    crate::telemetry::instance_operations(population)?
        .schedulers()?
        .ok_or_else(|| culprit_protocol::CollectionStop::InvalidPage.error())
}

#[test]
fn foreign_engine_scope_source_and_unordered_bounds_refuse_measured_scheduler_context() {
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
fn ordinary_snapshot_rows_have_no_invented_native_read_interval_and_sharing_withdraws_private_native_details() {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!("../../../../../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.pressure = Some(Pressure {
        native: crate::waits::PressureNative { resource_counters: Some(vec![sample(0)]), ..Default::default() },
        ..Default::default()
    });
    snapshot.sources.retain(|source| source.source != crate::source_id::SCHEDULERS);
    snapshot.sources.push(SourceOutcome {
        source: culprit_model::SourceId::parse(crate::source_id::SCHEDULERS).expect("a valid source identifier"),
        state: SourceState::Collected,
        reason: None,
    });
    let report = super::super::snapshot_resources(&snapshot).schedulers().unwrap().unwrap();
    assert!(report.context.is_none() && report.read_complete.is_none() && report.native_rows.is_none());
    let original = serde_json::to_value(&snapshot).unwrap();
    let shared = {
        let snapshot: &crate::SnapshotDraft = &snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        crate::redact::redact_snapshot_in(&crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap()).unwrap()
    };
    assert!(super::super::snapshot_resources(&shared).schedulers().is_err());
    let parent = super::super::explain_snapshot(&shared).unwrap().unwrap();
    let withheld = parent.schedulers.as_deref().unwrap();
    assert_eq!(withheld.source_state, SourceState::Unavailable);
    assert!(withheld.entries.is_empty());
    assert!(withheld.limitations.contains(&t!("view.schedulers.invalid")));
    assert_eq!(serde_json::to_value(&snapshot).unwrap(), original);
    let json = serde_json::to_string(&shared).unwrap();
    assert!(!json.contains("HIDDEN ONLINE"));
    assert!(!json.contains("sys.dm_os_schedulers"));
}
