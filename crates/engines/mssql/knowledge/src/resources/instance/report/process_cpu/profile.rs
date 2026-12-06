//! Three native populations preserve independent availability, counts and sample clocks.
use culprit_model::{
    Result, SourceState, StateSourceCoverage, format, locate_error, native_counters::NativeCounterSet, t,
};
use culprit_protocol::{NativeReadContext, ObservationReadContext};

use super::super::{InstanceResourceGroup, ProcessCpuPopulationReport, ProcessCpuReport};
use super::{empty, field, fill, invalid};
use crate::resources::processor::{
    MSSQL_CPU_HISTORY_SOURCE, MSSQL_CPU_POOLS_SOURCE, MssqlCpuHistoryPoint, MssqlCpuPoolPoint,
    PROCESSOR_TOPOLOGY_SOURCE,
};

pub struct CpuProfileRow<'a> {
    pub source: &'a str,
    pub key: &'a str,
    pub sample: Option<&'a NativeCounterSet>,
}

pub fn explain_rows(
    context: NativeReadContext,
    coverages: &[StateSourceCoverage],
    rows: &[CpuProfileRow<'_>],
    read_complete: bool,
) -> Result<ProcessCpuReport> {
    let mut report = empty(SourceState::Collected);
    report.context = Some(ObservationReadContext::Native { context: Box::new(context) });
    report.read_complete = Some(read_complete);
    let mut totals = Vec::new();
    for row in rows.iter().filter(|row| row.source == PROCESSOR_TOPOLOGY_SOURCE) {
        if let Some(sample) = row.sample {
            totals.push(sample);
        }
    }
    fill(&mut report, &totals)?;
    for name in [PROCESSOR_TOPOLOGY_SOURCE, MSSQL_CPU_POOLS_SOURCE, MSSQL_CPU_HISTORY_SOURCE] {
        let coverage =
            coverages.iter().find(|coverage| coverage.source == name).ok_or_else(|| locate_error!(invalid()))?;
        let population_rows = rows.iter().filter(|row| row.source == name).collect::<Vec<_>>();
        if population_rows.len() > coverage.records as usize
            || read_complete && population_rows.len() != coverage.records as usize
        {
            return Err(locate_error!(invalid()));
        }
        let state = if !read_complete && matches!(coverage.state, SourceState::Collected | SourceState::Partial) {
            SourceState::Partial
        } else {
            coverage.state
        };
        if !matches!(state, SourceState::Collected | SourceState::Empty) {
            report.source_state = SourceState::Partial;
        }
        let (title, entries, at) = if name == MSSQL_CPU_POOLS_SOURCE {
            let entries = population_rows.iter().map(|row| pool_entry(row)).collect::<Result<Vec<_>>>()?;
            let at = population_rows.first().and_then(|row| {
                row.sample.and_then(|sample| {
                    MssqlCpuPoolPoint::from_sample(sample).ok().map(|point| point.observed_at().to_owned())
                })
            });
            (t!("view.process_cpu.population.pools"), entries, at)
        } else if name == MSSQL_CPU_HISTORY_SOURCE {
            let entries = population_rows.iter().map(|row| history_entry(row)).collect::<Result<Vec<_>>>()?;
            let at = population_rows.first().and_then(|row| {
                row.sample.and_then(|sample| {
                    MssqlCpuHistoryPoint::from_sample(sample).ok().map(|point| point.observed_at().to_owned())
                })
            });
            (t!("view.process_cpu.population.history"), entries, at)
        } else {
            continue;
        };
        let summary = if matches!(state, SourceState::Unavailable | SourceState::NotApplicable) {
            t!("view.process_cpu.population.unavailable")
        } else {
            t!("view.process_cpu.population.recorded", count = format::digits(population_rows.len().to_string()))
        };
        report.populations.push(ProcessCpuPopulationReport {
            native_source: coverage.clone(),
            source_state: state,
            read_complete,
            observed_at: at,
            native_rows: coverage.records,
            observed_rows: population_rows.len() as u32,
            title,
            summary,
            limitations: vec![
                t!("view.process_cpu.limit.original_point"),
                if name == MSSQL_CPU_POOLS_SOURCE {
                    t!("view.process_cpu.limit.pool_reset")
                } else {
                    t!("view.process_cpu.limit.native_sample")
                },
            ],
            entries,
        });
    }
    report.native_source = coverages.iter().find(|source| source.source == PROCESSOR_TOPOLOGY_SOURCE).cloned();
    report.summary = t!("view.process_cpu.profile.recorded");
    report.limitations = vec![
        t!("view.process_cpu.limit.original_point"),
        t!("view.process_cpu.limit.no_other"),
        t!("view.process_cpu.limit.two_captures"),
    ];
    if !read_complete {
        report.limitations.push(t!("view.instance_resources.limit.read"));
    }
    if rows.is_empty() {
        report.source_state = SourceState::Unavailable;
        report.summary = t!("view.process_cpu.summary.unavailable");
    }
    Ok(report)
}

fn pool_entry(row: &CpuProfileRow<'_>) -> Result<InstanceResourceGroup> {
    let Some(sample) = row.sample else { return Err(locate_error!(invalid())) };
    let point = MssqlCpuPoolPoint::from_sample(sample)?;
    Ok(InstanceResourceGroup {
        key: row.key.to_owned(),
        title: t!("view.process_cpu.pool.title", id = point.pool_id()),
        fields: vec![
            field("pool_id", t!("view.process_cpu.field.pool_id"), Some(point.pool_id())),
            field("total_cpu_usage_ms", t!("view.process_cpu.field.pool_cpu_ms"), point.total_ms()),
            field(
                "statistics_started_without_offset",
                t!("view.process_cpu.field.pool_reset"),
                Some(point.statistics_started()),
            ),
            field("sample_ms_ticks", t!("view.process_cpu.field.sampled_ticks"), Some(point.sample_ticks())),
            field(
                "host_logical_processors",
                t!("view.process_cpu.field.host_processors"),
                Some(point.host_processors()),
            ),
        ],
    })
}

fn history_entry(row: &CpuProfileRow<'_>) -> Result<InstanceResourceGroup> {
    let Some(sample) = row.sample else { return Err(locate_error!(invalid())) };
    let point = MssqlCpuHistoryPoint::from_sample(sample)?;
    let other_process = point.other_process_percent().map(|value| value.to_string());
    Ok(InstanceResourceGroup {
        key: row.key.to_owned(),
        title: t!("view.process_cpu.population.history"),
        fields: vec![
            field("record_ms_ticks", t!("view.process_cpu.field.record_ticks"), Some(point.record_ticks())),
            field("sample_ms_ticks", t!("view.process_cpu.field.sampled_ticks"), Some(point.sample_ticks())),
            field("host_platform", t!("view.process_cpu.field.platform"), point.platform()),
            field("process_cpu_percent", t!("view.process_cpu.field.native_process_percent"), point.process_percent()),
            field("idle_cpu_percent", t!("view.process_cpu.field.native_idle_percent"), point.idle_percent()),
            field(
                "other_process_cpu_percent",
                t!("view.process_cpu.field.other_process_percent"),
                other_process.as_deref(),
            ),
            field("raw_process_utilization", t!("view.process_cpu.field.raw_process"), point.raw_process()),
            field("raw_system_idle", t!("view.process_cpu.field.raw_idle"), point.raw_idle()),
        ],
    })
}
