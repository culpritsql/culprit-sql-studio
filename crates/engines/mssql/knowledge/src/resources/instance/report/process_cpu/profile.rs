//! Three native populations preserve independent availability, counts and sample clocks.
use culprit_model::{Result, SourceState, StateSourceCoverage, format, locate_error, t};
use culprit_protocol::{NativeReadContext, ObservationReadContext};

use super::super::{InstanceResourceGroup, ProcessCpuPopulationReport, ProcessCpuReport};
use super::{empty, field, fill_point, invalid};
use crate::resources::processor::{
    CpuPoint, CpuProfileRow, MSSQL_CPU_HISTORY_SOURCE, MSSQL_CPU_POOLS_SOURCE, MssqlCpuHistoryPoint, MssqlCpuPoolPoint,
    MssqlProcessCpuPoint, PROCESSOR_TOPOLOGY_SOURCE,
};
use crate::resources::processor_capture::ProcessorRead;

/// Counts include the host topology gauges. Only process totals, pools and history
/// contain CPU measurements. Validate every original before producing any report.
#[derive(Default)]
pub(super) struct CpuPopulations<'a> {
    pub(super) totals: Option<MssqlProcessCpuPoint<'a>>,
    pools: Vec<(&'a str, MssqlCpuPoolPoint<'a>)>,
    history: Vec<(&'a str, MssqlCpuHistoryPoint<'a>)>,
    observed: usize,
}

impl<'a> CpuPopulations<'a> {
    pub(super) fn read(
        context: &NativeReadContext,
        coverages: &[StateSourceCoverage],
        rows: impl IntoIterator<Item = Result<CpuProfileRow<'a>>>,
        complete: bool,
    ) -> Result<Self> {
        let mut populations = Self::default();
        let keys = rows.into_iter().map(|row| {
            let row = row?;
            let (source, key) = (row.source, row.key);
            match row.into_point(context)? {
                CpuPoint::Gauge => {}
                CpuPoint::Totals(point) => {
                    if populations.totals.replace(point).is_some() {
                        return Err(locate_error!(invalid()));
                    }
                }
                CpuPoint::Pool(point) => populations.pools.push((key, point)),
                CpuPoint::History(point) => populations.history.push((key, point)),
            }
            populations.observed += 1;
            Ok((source, key))
        });
        culprit_protocol::captured_snapshot::population::validate(coverages, complete, keys, None)
            .map_err(|_| locate_error!(invalid()))?;
        Ok(populations)
    }
}

pub fn explain_rows<'a>(
    context: NativeReadContext,
    coverages: &[StateSourceCoverage],
    rows: impl IntoIterator<Item = Result<CpuProfileRow<'a>>>,
    read_complete: bool,
) -> Result<ProcessCpuReport> {
    if !context.is_valid()
        || !ProcessorRead::ProcessCpu.accepts_population(&context.target, &context.partition, coverages)
    {
        return Err(locate_error!(invalid()));
    }
    let points = CpuPopulations::read(&context, coverages, rows, read_complete)?;
    let mut report = empty(SourceState::Collected);
    report.context = Some(ObservationReadContext::Native { context: Box::new(context) });
    report.read_complete = Some(read_complete);
    if let Some(point) = &points.totals {
        fill_point(&mut report, point);
    }
    for name in [PROCESSOR_TOPOLOGY_SOURCE, MSSQL_CPU_POOLS_SOURCE, MSSQL_CPU_HISTORY_SOURCE] {
        let coverage =
            coverages.iter().find(|coverage| coverage.source == name).ok_or_else(|| locate_error!(invalid()))?;
        let state = if !read_complete && matches!(coverage.state, SourceState::Collected | SourceState::Partial) {
            SourceState::Partial
        } else {
            coverage.state
        };
        if !matches!(state, SourceState::Collected | SourceState::Empty) {
            report.source_state = SourceState::Partial;
        }
        let (title, entries, at) = match name {
            MSSQL_CPU_POOLS_SOURCE => (
                t!("view.process_cpu.population.pools"),
                points.pools.iter().map(|(key, point)| pool_entry(key, point)).collect::<Vec<_>>(),
                points.pools.first().map(|(_, point)| point.observed_at().to_owned()),
            ),
            MSSQL_CPU_HISTORY_SOURCE => (
                t!("view.process_cpu.population.history"),
                points.history.iter().map(|(key, point)| history_entry(key, point)).collect::<Vec<_>>(),
                points.history.first().map(|(_, point)| point.observed_at().to_owned()),
            ),
            _ => continue,
        };
        let summary = if matches!(state, SourceState::Unavailable | SourceState::NotApplicable) {
            t!("view.process_cpu.population.unavailable")
        } else {
            t!("view.process_cpu.population.recorded", count = format::digits(entries.len().to_string()))
        };
        report.populations.push(ProcessCpuPopulationReport {
            native_source: coverage.clone(),
            source_state: state,
            read_complete,
            observed_at: at,
            native_rows: coverage.records,
            observed_rows: entries.len() as u32,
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
    if points.observed == 0 {
        report.source_state = SourceState::Unavailable;
        report.summary = t!("view.process_cpu.summary.unavailable");
    }
    Ok(report)
}

fn pool_entry(key: &str, point: &MssqlCpuPoolPoint<'_>) -> InstanceResourceGroup {
    InstanceResourceGroup {
        key: key.to_owned(),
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
    }
}

fn history_entry(key: &str, point: &MssqlCpuHistoryPoint<'_>) -> InstanceResourceGroup {
    let other_process = point.other_process_percent().map(|value| value.to_string());
    InstanceResourceGroup {
        key: key.to_owned(),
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
    }
}
