//! Controlled native-shaped points through the same common view; no native cost or current-owner claim.

#[path = "../../../tests/support/capture_fixtures/mod.rs"]
pub mod capture_fixtures;
#[path = "support/recordings.rs"]
mod recordings;

use crate::capture_fixtures::mssql_instance_resources::InstanceResourceCase;
use crate::capture_fixtures::mssql_instance_resources::ProcessCpuCase;
use crate::capture_fixtures::mssql_instance_resources::instance_resource_cpu_evidence;
use crate::capture_fixtures::mssql_instance_resources::instance_resource_evidence;
use crate::capture_fixtures::mssql_instance_resources::schedulers::SchedulerCase;
use crate::capture_fixtures::mssql_instance_resources::schedulers::instance_resource_scheduler_evidence;
use crate::capture_fixtures::{
    mssql_instance_resources::process_cpu_profile::{
        ProcessCpuIntervalCase, process_cpu_interval, process_cpu_interval_originals,
    },
    numa_nodes::{NumaNodeCase, numa_node_evidence},
    own_reports,
};
use culprit_core::{Observation, telemetry::*};
use culprit_mssql::resources::{
    instance::{
        INSTANCE_RESOURCES_SOURCE, InstanceResourceRead,
        report::{InstanceResourceReport, original::explain_cpu, unavailable},
    },
    sample::{ResourcePoint, ResourceSample},
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{DatasetFields, ObservationReadContext, saved_report::LendsRead};
use std::collections::BTreeMap;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    culprit_model::i18n::scope("en", generate)
}

/// What a scan keeps of a read of the server.
fn kept(source: &CollectionDescription, rows: &[TelemetryRecord]) -> culprit_model::Result<InstanceResourceRead> {
    let mut points = rows.iter().filter_map(|row| {
        let TelemetryRecord::Operational(row) = row else { panic!("only rows of the engine") };
        match row.resource_point() {
            Some(ResourcePoint::Instance(point)) => Some(Box::new(point.clone())),
            _ => None,
        }
    });
    let snapshot = source.observation.snapshot().expect("a read of the server is a snapshot");
    let coverage = snapshot.sources.iter().find(|coverage| coverage.source == INSTANCE_RESOURCES_SOURCE);
    Ok(InstanceResourceRead {
        context: ObservationReadContext::Native {
            context: Box::new(SourceObservation::snapshot_read_context(source)?),
        },
        source: coverage.expect("a read of the server asks for the server").clone(),
        observation: points.next_back(),
        read_complete: true,
    })
}

fn generate() -> Result<(), Box<dyn std::error::Error>> {
    let mut cases: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for (name, case) in [
        ("exact", InstanceResourceCase::Exact),
        ("zero", InstanceResourceCase::Zero),
        ("unreported", InstanceResourceCase::Unreported),
        ("pressure", InstanceResourceCase::Pressure),
        ("truncated", InstanceResourceCase::Truncated),
        ("unknown", InstanceResourceCase::UnknownFlags),
        ("denied", InstanceResourceCase::Denied),
    ] {
        let (source, rows) = instance_resource_evidence(case);
        let read = kept(&source, &rows)?;
        let report = culprit_mssql::resources::instance::report::explain(&read)?;
        cases.insert(name.into(), serde_json::json!({"read":read,"report":report}));
    }
    for (name, case) in [
        ("cpu_exact", ProcessCpuCase::Exact),
        ("cpu_zero", ProcessCpuCase::Zero),
        ("cpu_null", ProcessCpuCase::Null),
        ("cpu_partial", ProcessCpuCase::Partial),
        ("cpu_denied", ProcessCpuCase::Denied),
    ] {
        let (source, rows) = instance_resource_cpu_evidence(case);
        let read = kept(&source, &rows)?;
        let report = own_reports::mssql_instance_resources::explained(&source, &rows);
        cases.insert(name.into(), serde_json::json!({"read":read,"report":report}));
    }
    for (name, case) in [
        ("schedulers_exact", SchedulerCase::Exact),
        ("schedulers_zero", SchedulerCase::MeasuredZero),
        ("schedulers_null", SchedulerCase::NativeNull),
        ("schedulers_unavailable", SchedulerCase::ColumnUnavailable),
        ("schedulers_partial", SchedulerCase::NativePartial),
        ("schedulers_owner_unknown", SchedulerCase::UnqualifiedOwner),
        ("schedulers_denied", SchedulerCase::Denied),
        ("schedulers_limited", SchedulerCase::Limited),
        ("schedulers_sql2019", SchedulerCase::Sql2019Layout),
        ("schedulers_sql2022", SchedulerCase::Sql2022Layout),
        ("schedulers_modern_nulls", SchedulerCase::ModernNulls),
        ("schedulers_spinlock_raw_positive", SchedulerCase::SpinlockRawPositive),
    ] {
        let (source, rows) = instance_resource_scheduler_evidence(case);
        let read = kept(&source, &rows)?;
        let report = own_reports::mssql_instance_resources::explained(&source, &rows);
        cases.insert(name.into(), serde_json::json!({"read":read,"report":report}));
    }
    for (name, case) in [
        ("numa_exact", NumaNodeCase::Exact),
        ("numa_zero", NumaNodeCase::Zero),
        ("numa_null", NumaNodeCase::NativeNull),
        ("numa_unavailable", NumaNodeCase::ColumnUnavailable),
        ("numa_partial", NumaNodeCase::PartialMemory),
        ("numa_cpu_denied", NumaNodeCase::CpuDenied),
        ("numa_both_denied", NumaNodeCase::BothDenied),
        ("numa_limited", NumaNodeCase::Limited),
    ] {
        let (source, records) = numa_node_evidence(case);
        let report = own_reports::numa_nodes::explained(&source, &records);
        cases.insert(name.into(), serde_json::json!({"source":source,"report":report}));
    }
    for case in ProcessCpuIntervalCase::ALL {
        let [first, second] = process_cpu_interval_originals(case);
        let processors = |read: &CapturedOperationalRead| {
            let dataset = DatasetFields::Native(MssqlDataset::ProcessCpu);
            explain_cpu::<Observation>(&read.lend_read(dataset)?)
        };
        let report = InstanceResourceReport {
            process_cpu_originals: Some(vec![processors(&first)?, processors(&second)?]),
            process_cpu_interval: Some(Box::new(process_cpu_interval(&first, &second)?)),
            ..unavailable()
        };
        cases.insert(format!("cpu_profile_{case:?}").to_lowercase(), serde_json::json!({"read":null,"report":report}));
    }
    let path = recordings::folder().join("instance-resources.sample.json");
    std::fs::write(path, serde_json::to_string_pretty(&cases)? + "\n")?;
    Ok(())
}
