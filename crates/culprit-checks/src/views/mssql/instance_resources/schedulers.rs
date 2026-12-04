//! Per-scheduler context is independent of the aggregate resource point and identifies no database cause.
use culprit_core::{
    ResetMarker, SchedulerEntry, SchedulerField, SchedulerFieldAvailability, SchedulerReport,
    SchedulerUnqualifiedValue, SnapshotDraft as Snapshot, SourceState, telemetry::*,
};
use culprit_model::{Result, format, locate_error, t};
use std::collections::BTreeSet;

pub const MAX_PRESENTED_SCHEDULERS: usize = 256;

pub(super) fn explain_source(
    source: &CollectionDescription,
    coverage: &StateSourceCoverage,
    observations: &[&culprit_core::Observation],
    read_complete: bool,
) -> Result<SchedulerReport> {
    let context = NativeReadContext::from_snapshot(source)?;
    let pool = mssql_pool_current_authority(source)?.filter(|authority| authority.native.is_some());
    let snapshot = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    if !valid_owner(&context) && pool.is_none()
        || snapshot.dataset != SnapshotDataset::Operational
        || !snapshot.sources.iter().any(|value| value == coverage)
        || coverage.source != culprit_core::source_id::SCHEDULERS
        || coverage.records as usize > MAX_MSSQL_SCHEDULERS
        || observations.len() > coverage.records as usize
        || read_complete && observations.len() != coverage.records as usize
        || !observations.is_empty() && !matches!(coverage.state, SourceState::Collected | SourceState::Partial)
    {
        return Err(locate_error!(invalid()));
    }
    let mut samples = Vec::with_capacity(observations.len());
    for row in observations {
        if !row.is_valid() || row.source != coverage.source {
            return Err(locate_error!(invalid()));
        }
        if pool.is_some_and(|authority| !authority.accepts_operational(snapshot, row)) {
            return Err(locate_error!(invalid()));
        }
        let culprit_core::ObservationBody::CounterSet(sample) = &row.body else {
            return Err(locate_error!(invalid()));
        };
        samples.push(sample.as_ref());
    }
    let mut report = render(&samples, coverage.state)?;
    report.context = Some(ObservationReadContext::Native { context: Box::new(context.clone()) });
    report.native_source = Some(coverage.clone());
    report.native_rows = Some(coverage.records);
    report.read_complete = Some(read_complete);
    report.source_reason = coverage.error_code.map(|_| t!("view.schedulers.source_error"));
    if !read_complete && matches!(coverage.state, SourceState::Collected | SourceState::Empty | SourceState::Partial) {
        report.source_state = SourceState::Partial;
        report.limitations.push(t!("view.schedulers.limit.read"));
    }
    if !context.has_qualified_local_owner() {
        report.limitations.push(t!("view.schedulers.limit.owner"));
    }
    if pool.is_some() {
        report.limitations.push(t!("view.pool_operational.limit.scope"));
    }
    qualify(&mut report);
    Ok(report)
}

pub(super) fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<SchedulerReport>> {
    let samples = snapshot
        .pressure
        .as_ref()
        .and_then(|pressure| pressure.resource_counters.as_deref())
        .unwrap_or_default()
        .iter()
        .filter(|sample| scheduler_candidate(sample))
        .collect::<Vec<_>>();
    let source = snapshot.sources.iter().find(|source| source.source == culprit_core::source_id::SCHEDULERS);
    if samples.is_empty() && source.is_none() {
        return Ok(None);
    }
    if snapshot.server.engine != culprit_core::engine_ids::MSSQL {
        return Err(locate_error!(invalid()));
    }
    if !super::super::source_coverage::consistent_source(
        source,
        samples.iter().map(|_| culprit_core::source_id::SCHEDULERS),
    ) {
        return Err(locate_error!(invalid()));
    }
    let mut report = render(&samples, source.map_or(SourceState::Unavailable, |source| source.state))?;
    report.source_reason = source.and_then(|source| source.reason_text().map(str::to_owned));
    report.limitations.push(t!("view.schedulers.limit.original"));
    if samples.is_empty() && matches!(report.source_state, SourceState::Collected | SourceState::Partial) {
        report.source_state = SourceState::Partial;
        report.limitations.push(t!("view.schedulers.limit.read"));
    }
    qualify(&mut report);
    Ok(Some(report))
}

fn valid_owner(context: &NativeReadContext) -> bool {
    context.is_valid()
        && matches!(&context.target, CollectionTarget::Shared(resource)
        if resource.engine == culprit_core::engine_ids::MSSQL && resource.kind == SharedResourceKind::Instance)
}
fn render(samples: &[&NativeCounterSet], state: SourceState) -> Result<SchedulerReport> {
    if samples.len() > MAX_MSSQL_SCHEDULERS {
        return Err(locate_error!(invalid()));
    }
    let mut keys = BTreeSet::new();
    // Validate ALL retained rows before presentation; an invalid/duplicate tail cannot hide beyond the cap.
    let mut keyed_points = Vec::with_capacity(samples.len());
    for sample in samples {
        let point = MssqlSchedulerPoint::from_sample(sample)?;
        let key = point.sample().key()?;
        if !keys.insert(key.clone()) {
            return Err(locate_error!(invalid()));
        }
        keyed_points.push((point, key));
    }
    let entries = keyed_points
        .into_iter()
        .take(MAX_PRESENTED_SCHEDULERS)
        .map(|(point, key)| entry(&point, key))
        .collect::<Result<Vec<_>>>()?;
    let mut report = empty(state);
    report.observed_rows = samples.len() as u32;
    report.presented_rows = entries.len() as u32;
    report.entries_limited = entries.len() < samples.len();
    if !entries.is_empty() {
        report.summary = t!("view.schedulers.summary.recorded");
    }
    report.entries = entries;
    Ok(report)
}
fn empty(state: SourceState) -> SchedulerReport {
    SchedulerReport {
        scope: culprit_core::MeasurementScope::Server,
        population: String::new(),
        context: None,
        native_source: None,
        source_state: state,
        source_reason: None,
        read_complete: None,
        native_rows: None,
        observed_rows: 0,
        presented_rows: 0,
        entries_limited: false,
        title: t!("view.schedulers.title"),
        summary: t!("view.schedulers.summary.unavailable"),
        limitations: vec![
            t!("view.schedulers.limit.scope"),
            t!("view.schedulers.limit.clock"),
            t!("view.schedulers.limit.counters"),
        ],
        entries: vec![],
    }
}
fn entry(point: &MssqlSchedulerPoint<'_>, observation_key: String) -> Result<SchedulerEntry> {
    let mut fields = Vec::with_capacity(MSSQL_SCHEDULER_FIELDS.len() - 1);
    for field in MSSQL_SCHEDULER_FIELDS.iter().filter(|field| !matches!(field.kind, MssqlNativeFieldKind::Identity)) {
        let (value, unqualified, availability) = match point.field(field)? {
            MssqlNativeFieldValue::Observed(value) => (Some(value.into()), None, SchedulerFieldAvailability::Observed),
            MssqlNativeFieldValue::Unqualified { native_value, required_global_trace_flag } => (
                None,
                Some(SchedulerUnqualifiedValue { native_value: native_value.into(), required_global_trace_flag }),
                SchedulerFieldAvailability::InstrumentationUnqualified,
            ),
            MssqlNativeFieldValue::NativeNull => (None, None, SchedulerFieldAvailability::NativeNull),
            MssqlNativeFieldValue::ColumnUnavailable => (None, None, SchedulerFieldAvailability::ColumnUnavailable),
        };
        let (unit, nature, reset) = match field.kind {
            MssqlNativeFieldKind::Counter { unit, nature }
            | MssqlNativeFieldKind::UnqualifiedCounter { unit, nature, .. } => {
                (Some(unit), Some(nature), Some(ResetMarker::Unknown))
            }
            _ => (None, None, None),
        };
        fields.push(SchedulerField {
            native_name: field.name.into(),
            label: label(field.name)?,
            value,
            availability,
            unqualified,
            explanation: match field.kind {
                MssqlNativeFieldKind::UnqualifiedCounter { required_global_trace_flag, .. } => Some(t!(
                    "view.schedulers.counter.instrumentation",
                    flag = format::digits(required_global_trace_flag.to_string())
                )),
                _ => explanation(field.name, unit, nature),
            },
            unit,
            nature,
            reset,
        });
    }
    Ok(SchedulerEntry {
        observation_key,
        scheduler_id: point.scheduler_id().into(),
        title: t!("view.schedulers.entry", id = format::digits(point.scheduler_id().into())),
        fields,
    })
}
fn explanation(name: &str, unit: Option<CounterUnit>, nature: Option<CounterNature>) -> Option<String> {
    match name {
        "queued_disk_io_count" => Some(t!("view.schedulers.counter.queued_io")),
        "total_enqueued_tasks" => Some(t!("view.schedulers.counter.enqueued")),
        "total_signal_time" => Some(t!("view.schedulers.counter.signal")),
        "total_waits_completed" => Some(t!("view.schedulers.counter.waits_completed")),
        "total_completed_tasks" => Some(t!("view.schedulers.counter.removed")),
        _ => match (unit, nature) {
            (Some(CounterUnit::Unknown), _) => Some(t!("view.schedulers.counter.unknown")),
            (_, Some(CounterNature::Cumulative)) => Some(t!("view.schedulers.counter.cumulative")),
            _ => None,
        },
    }
}
fn label(name: &str) -> Result<String> {
    Ok(match name {
        "parent_node_id" => t!("view.schedulers.field.parent_node_id"),
        "cpu_id" => t!("view.schedulers.field.cpu_id"),
        "status" => t!("view.schedulers.field.status"),
        "is_online" => t!("view.schedulers.field.is_online"),
        "is_idle" => t!("view.schedulers.field.is_idle"),
        "failed_to_create_worker" => t!("view.schedulers.field.failed_to_create_worker"),
        "current_tasks_count" => t!("view.schedulers.field.current_tasks_count"),
        "runnable_tasks_count" => t!("view.schedulers.field.runnable_tasks_count"),
        "current_workers_count" => t!("view.schedulers.field.current_workers_count"),
        "active_workers_count" => t!("view.schedulers.field.active_workers_count"),
        "work_queue_count" => t!("view.schedulers.field.work_queue_count"),
        "pending_disk_io_count" => t!("view.schedulers.field.pending_disk_io_count"),
        "preemptive_switches_count" => t!("view.schedulers.field.preemptive_switches_count"),
        "context_switches_count" => t!("view.schedulers.field.context_switches_count"),
        "idle_switches_count" => t!("view.schedulers.field.idle_switches_count"),
        "load_factor" => t!("view.schedulers.field.load_factor"),
        "yield_count" => t!("view.schedulers.field.yield_count"),
        "last_timer_activity" => t!("view.schedulers.field.last_timer_activity"),
        "total_cpu_usage_ms" => t!("view.schedulers.field.total_cpu_usage_ms"),
        "total_scheduler_delay_ms" => t!("view.schedulers.field.total_scheduler_delay_ms"),
        "ideal_workers_limit" => t!("view.schedulers.field.ideal_workers_limit"),
        "queued_disk_io_count" => t!("view.schedulers.field.queued_disk_io_count"),
        "total_enqueued_tasks" => t!("view.schedulers.field.total_enqueued_tasks"),
        "total_signal_time" => t!("view.schedulers.field.total_signal_time"),
        "total_waits_completed" => t!("view.schedulers.field.total_waits_completed"),
        "total_completed_tasks" => t!("view.schedulers.field.total_completed_tasks"),
        "spinlock_wait_time_ms" => t!("view.schedulers.field.spinlock_wait_time_ms"),
        "spinlock_max_wait_time_ms" => t!("view.schedulers.field.spinlock_max_wait_time_ms"),
        "spinlock_wait_count" => t!("view.schedulers.field.spinlock_wait_count"),
        _ => return Err(locate_error!(invalid())),
    })
}
fn qualify(report: &mut SchedulerReport) {
    report.population = t!(
        "view.schedulers.population",
        native = report
            .native_rows
            .map(|rows| format::digits(rows.to_string()))
            .unwrap_or_else(|| t!("view.database_properties.unknown")),
        observed = format::digits(report.observed_rows.to_string()),
        presented = format::digits(report.presented_rows.to_string())
    );
    if report.source_state == SourceState::Partial {
        report.limitations.push(t!("view.schedulers.limit.partial"));
    }
    if report.entries_limited {
        report.limitations.push(t!("view.schedulers.limit.presentation"));
    }
}
pub(super) fn invalid_report() -> SchedulerReport {
    let mut report = empty(SourceState::Unavailable);
    report.limitations.push(t!("view.schedulers.invalid"));
    qualify(&mut report);
    report
}
fn invalid() -> culprit_core::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
