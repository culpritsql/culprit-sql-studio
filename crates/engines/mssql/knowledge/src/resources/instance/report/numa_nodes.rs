//! Current source positions, not physical-topology joins, CPU percentages or memory pressure causes.

use crate::resources::{numa_nodes::NumaNodeRead, sample::ResourceSample};
use std::collections::BTreeSet;

use culprit_model::{
    Error, MeasurementScope, ResetMarker, Result, SourceState, StateSourceCoverage, format, i18n::Message,
    locate_error, native_counters::NativeCounterSet, t,
};
use culprit_protocol::{CollectionStop, NativeReadContext, ObservationReadContext};

use super::{
    InstanceResourceReport, NumaNodeEntry, NumaNodeField, NumaNodeFieldAvailability as Availability,
    NumaNodePopulationReport, NumaNodeReport,
};
use crate::resources::{
    native_fields::{MssqlNativeFieldKind, MssqlNativeFieldValue},
    numa_nodes::{MssqlNumaNodeKind, MssqlNumaNodePoint},
};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.numa_nodes.title"));

const DISPLAY_NODES: usize = 256;

pub fn explain_rows<'a, Row: ResourceSample + 'a>(
    context: NativeReadContext,
    coverages: &[StateSourceCoverage],
    observations: impl IntoIterator<Item = &'a Row>,
    total_records: u32,
    complete: bool,
) -> Result<InstanceResourceReport> {
    let mut samples = Vec::new();
    for row in observations {
        if samples.len() >= total_records as usize || !row.is_valid() {
            return Err(locate_error!(invalid()));
        }
        let counters = row.counter_set().ok_or_else(|| locate_error!(invalid()))?;
        samples.push((row.sample_identity().source.as_str(), counters));
    }
    explain_populations(context, coverages, &samples, total_records, complete)
}

fn explain_populations(
    context: NativeReadContext,
    coverages: &[StateSourceCoverage],
    rows: &[(&str, &NativeCounterSet)],
    total_records: u32,
    complete: bool,
) -> Result<InstanceResourceReport> {
    if rows.len() > total_records as usize || complete && rows.len() != total_records as usize {
        return Err(locate_error!(invalid()));
    }
    let mut populations = Vec::new();
    for kind in MssqlNumaNodeKind::ALL {
        let coverage = coverages
            .iter()
            .find(|coverage| coverage.source == kind.source())
            .ok_or_else(|| locate_error!(invalid()))?;
        let native_rows = rows.iter().filter(|(source, _)| *source == kind.source()).collect::<Vec<_>>();
        if native_rows.len() > coverage.records as usize
            || complete && native_rows.len() != coverage.records as usize
            || !native_rows.is_empty() && !matches!(coverage.state, SourceState::Collected | SourceState::Partial)
        {
            return Err(locate_error!(invalid()));
        }
        let mut unique = BTreeSet::new();
        let mut entries = Vec::new();
        for (_, sample) in &native_rows {
            let point = MssqlNumaNodePoint::from_sample(sample)?;
            if point.kind() != kind || !unique.insert(point.node_id()) {
                return Err(locate_error!(invalid()));
            }
            if entries.len() < DISPLAY_NODES {
                entries.push(entry(&point)?);
            }
        }
        let state = if !complete && matches!(coverage.state, SourceState::Collected | SourceState::Empty) {
            SourceState::Partial
        } else {
            coverage.state
        };
        populations.push(NumaNodePopulationReport {
            kind,
            native_source: coverage.clone(),
            source_state: state,
            native_rows: coverage.records,
            observed_rows: native_rows.len() as u32,
            entries_limited: native_rows.len() > entries.len(),
            title: title(kind),
            summary: t!(
                "view.numa_nodes.population",
                native = format::digits(coverage.records.to_string()),
                observed = format::digits(native_rows.len().to_string())
            ),
            entries,
        });
    }
    if rows.iter().any(|(source, _)| !MssqlNumaNodeKind::ALL.into_iter().any(|kind| *source == kind.source())) {
        return Err(locate_error!(invalid()));
    }
    let mut report = super::unavailable();
    report.title = REPORT_TITLE.display();
    report.summary = t!("view.numa_nodes.summary");
    report.limitations = limits();
    report.read_complete = Some(complete);
    report.source_state = if complete
        && populations
            .iter()
            .all(|population| matches!(population.source_state, SourceState::Collected | SourceState::Empty))
    {
        SourceState::Collected
    } else if populations.iter().any(|population| {
        matches!(population.source_state, SourceState::Collected | SourceState::Empty | SourceState::Partial)
    }) {
        SourceState::Partial
    } else {
        SourceState::Unavailable
    };
    report.numa_nodes = Some(Box::new(NumaNodeReport {
        scope: MeasurementScope::Server,
        context: Some(ObservationReadContext::Native { context: Box::new(context) }),
        read_complete: complete,
        title: report.title.as_str().to_owned(),
        summary: report.summary.clone(),
        limitations: report.limitations.clone(),
        populations,
    }));
    Ok(report)
}

fn entry(point: &MssqlNumaNodePoint<'_>) -> Result<NumaNodeEntry> {
    let mut fields = Vec::new();
    for field in point.kind().fields().iter().filter(|field| !matches!(field.kind, MssqlNativeFieldKind::Identity)) {
        let (value, availability) = match point.field(field)? {
            MssqlNativeFieldValue::Observed(value) => (Some(value.into()), Availability::Observed),
            MssqlNativeFieldValue::Counter(value) => (Some(value.to_string()), Availability::Observed),
            MssqlNativeFieldValue::NativeNull => (None, Availability::NativeNull),
            MssqlNativeFieldValue::ColumnUnavailable => (None, Availability::ColumnUnavailable),
            MssqlNativeFieldValue::Unqualified { .. } => return Err(locate_error!(invalid())),
        };
        let (unit, nature, reset) = match field.kind {
            MssqlNativeFieldKind::Counter { unit, nature } => (Some(unit), Some(nature), Some(ResetMarker::Unknown)),
            _ => (None, None, None),
        };
        fields.push(NumaNodeField {
            native_name: field.name.into(),
            label: label(field.name)?,
            value,
            availability,
            unit,
            nature,
            reset,
        });
    }
    Ok(NumaNodeEntry {
        observation_key: point.sample().key()?,
        node_id: point.node_id().into(),
        title: t!("view.numa_nodes.entry", id = point.node_id()),
        fields,
    })
}

fn title(kind: MssqlNumaNodeKind) -> String {
    match kind {
        MssqlNumaNodeKind::Cpu => t!("view.numa_nodes.cpu"),
        MssqlNumaNodeKind::Memory => t!("view.numa_nodes.memory"),
    }
}

fn limits() -> Vec<String> {
    vec![
        t!("view.numa_nodes.limit.scope"),
        t!("view.numa_nodes.limit.topology"),
        t!("view.numa_nodes.limit.memory"),
        t!("view.numa_nodes.limit.original"),
    ]
}

pub fn unavailable(reason: &Message) -> InstanceResourceReport {
    let mut report = super::unavailable();
    report.title = REPORT_TITLE.display();
    report.summary = reason.render();
    report.limitations = limits();
    report.numa_nodes = Some(Box::new(NumaNodeReport {
        scope: MeasurementScope::Server,
        context: None,
        read_complete: false,
        title: report.title.as_str().to_owned(),
        summary: report.summary.clone(),
        limitations: report.limitations.clone(),
        populations: vec![],
    }));
    report
}

fn label(name: &str) -> Result<String> {
    Ok(match name {
        "node_state_desc" => t!("view.numa_nodes.field.node_state_desc"),
        "memory_node_id" => t!("view.numa_nodes.field.memory_node_id"),
        "cpu_affinity_mask" => t!("view.numa_nodes.field.cpu_affinity_mask"),
        "online_scheduler_count" => t!("view.numa_nodes.field.online_scheduler_count"),
        "idle_scheduler_count" => t!("view.numa_nodes.field.idle_scheduler_count"),
        "active_worker_count" => t!("view.numa_nodes.field.active_worker_count"),
        "avg_load_balance" => t!("view.numa_nodes.field.avg_load_balance"),
        "timer_task_affinity_mask" => t!("view.numa_nodes.field.timer_task_affinity_mask"),
        "permanent_task_affinity_mask" => t!("view.numa_nodes.field.permanent_task_affinity_mask"),
        "resource_monitor_state" => t!("view.numa_nodes.field.resource_monitor_state"),
        "online_scheduler_mask" => t!("view.numa_nodes.field.online_scheduler_mask"),
        "processor_group" => t!("view.numa_nodes.field.processor_group"),
        "cpu_count" => t!("view.numa_nodes.field.cpu_count"),
        "virtual_address_space_reserved_kb" => t!("view.numa_nodes.field.virtual_address_space_reserved_kb"),
        "virtual_address_space_committed_kb" => t!("view.numa_nodes.field.virtual_address_space_committed_kb"),
        "locked_page_allocations_kb" => t!("view.numa_nodes.field.locked_page_allocations_kb"),
        "pages_kb" => t!("view.numa_nodes.field.pages_kb"),
        "shared_memory_reserved_kb" => t!("view.numa_nodes.field.shared_memory_reserved_kb"),
        "shared_memory_committed_kb" => t!("view.numa_nodes.field.shared_memory_committed_kb"),
        "foreign_committed_kb" => t!("view.numa_nodes.field.foreign_committed_kb"),
        "target_kb" => t!("view.numa_nodes.field.target_kb"),
        _ => return Err(locate_error!(invalid())),
    })
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_original_never_acquires_clock_population_or_aggregate_memory_proof() {
        let report = unavailable(&culprit_model::message!("view.numa_nodes.sharing_withheld"));
        let nodes = report.numa_nodes.unwrap();
        assert!(nodes.context.is_none() && nodes.populations.is_empty());
        assert!(!nodes.read_complete);
        assert!(
            report.groups.is_empty() && report.observed_at.is_none() && report.native_populations_complete.is_none()
        );
        assert_eq!(report.source_state, SourceState::Unavailable);
    }
}
