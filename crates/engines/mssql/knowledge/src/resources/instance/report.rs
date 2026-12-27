//! Shared native point evidence is informational. Neither a queue nor a memory size identifies a database cause.
use culprit_model::Counter;
use culprit_model::{Result, SourceState, format, i18n::Message, locate_error, t};
use culprit_protocol::{NativeReadContext, ObservationReadContext};

use super::{InstanceResourceRead, MssqlInstanceResourceObservation};

pub mod numa_nodes;
pub mod operational;
pub mod original;
pub mod process_cpu;
pub mod schedulers;
pub mod snapshot;

pub use culprit_mssql_portable::reports::instance::{
    InstanceResourceField, InstanceResourceGroup, NumaNodeEntry, NumaNodeField, NumaNodeFieldAvailability,
    NumaNodePopulationReport, ProcessCpuPopulationReport, SchedulerEntry, SchedulerField, SchedulerFieldAvailability,
    SchedulerUnqualifiedValue,
};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.instance_resources.title"));

pub type InstanceResourceReport = culprit_mssql_portable::reports::instance::InstanceResourceReport<
    culprit_protocol::DiagnosticCaptureRef,
    culprit_protocol::NativeReadContext,
    culprit_protocol::ObservationReadContext,
>;

pub type ProcessCpuReport = culprit_mssql_portable::reports::instance::ProcessCpuReport<
    culprit_protocol::DiagnosticCaptureRef,
    culprit_protocol::ObservationReadContext,
>;

pub type SchedulerReport =
    culprit_mssql_portable::reports::instance::SchedulerReport<culprit_protocol::ObservationReadContext>;

pub type NumaNodeReport =
    culprit_mssql_portable::reports::instance::NumaNodeReport<culprit_protocol::ObservationReadContext>;

pub type ProcessCpuIntervalReport = culprit_mssql_portable::reports::instance::ProcessCpuIntervalReport<
    culprit_protocol::DiagnosticCaptureRef,
    culprit_protocol::NativeReadContext,
>;

pub fn explain(read: &InstanceResourceRead) -> Result<InstanceResourceReport> {
    if !read.is_valid() {
        return Err(locate_error!(culprit_protocol::CollectionStop::InvalidPage.error()));
    }
    let mut report = unavailable();
    report.context = Some(read.context.clone());
    report.native_source = Some(read.source.clone());
    report.source_state =
        if !read.read_complete && matches!(read.source.state, SourceState::Collected | SourceState::Partial) {
            SourceState::Partial
        } else {
            read.source.state
        };
    report.read_complete = Some(read.read_complete);
    if !read.read_complete {
        report.limitations.push(t!("view.instance_resources.limit.read"));
    }
    let Some(point) = read.observation.as_deref() else {
        return Ok(report);
    };
    report.observed_at = Some(point.observed_at.clone());
    report.native_populations_complete = Some(point.has_complete_population());
    report.summary = if report.source_state == SourceState::Partial {
        t!("view.instance_resources.summary.partial")
    } else {
        t!("view.instance_resources.summary.recorded")
    };
    report.groups = groups(point);
    if !point.has_complete_population() {
        report.limitations.push(t!("view.instance_resources.limit.population"));
    }
    Ok(report)
}

pub fn unavailable() -> InstanceResourceReport {
    InstanceResourceReport {
        numa_nodes: None,
        process_cpu: None,
        process_cpu_originals: None,
        process_cpu_interval: None,
        schedulers: None,
        context: None,
        native_source: None,
        source_state: SourceState::Unavailable,
        read_complete: None,
        observed_at: None,
        native_populations_complete: None,
        title: REPORT_TITLE.display(),
        summary: t!("view.instance_resources.summary.unavailable"),
        limitations: vec![
            t!("view.instance_resources.limit.scope"),
            t!("view.instance_resources.limit.point"),
            t!("view.instance_resources.limit.cause"),
            t!("view.instance_resources.limit.wait"),
        ],
        groups: vec![],
    }
}

/// The scan recorded something about its server, and it doesn't hold up.
pub fn invalid_report() -> InstanceResourceReport {
    let mut report = unavailable();
    report.limitations.push(t!("view.instance_resources.invalid"));
    report
}

pub fn unavailable_cpu_original(reason: &Message) -> ProcessCpuReport {
    let mut report = process_cpu::invalid_report();
    report.summary = reason.render();
    report
}

pub fn pool_operational(
    context: NativeReadContext,
    source_state: SourceState,
    read_complete: bool,
) -> InstanceResourceReport {
    let mut report = unavailable();
    report.context = Some(ObservationReadContext::Native { context: Box::new(context) });
    report.source_state = source_state;
    report.read_complete = Some(read_complete);
    report.limitations.push(t!("view.pool_operational.limit.scope"));
    report
}

fn unavailable_snapshot(
    source_state: Option<SourceState>,
    cpu: Option<ProcessCpuReport>,
    schedulers: Option<SchedulerReport>,
) -> InstanceResourceReport {
    let mut report = unavailable();
    report.process_cpu = cpu.map(Box::new);
    report.schedulers = schedulers.map(Box::new);
    report.source_state = match source_state.unwrap_or(SourceState::Unavailable) {
        SourceState::Collected | SourceState::Empty | SourceState::Partial => SourceState::Partial,
        state => state,
    };
    report
}

pub fn with_cpu_originals(
    current: Option<Box<InstanceResourceReport>>,
    originals: Vec<ProcessCpuReport>,
    interval: ProcessCpuIntervalReport,
) -> Box<InstanceResourceReport> {
    let mut report = current.unwrap_or_else(|| Box::new(unavailable()));
    if report.process_cpu.is_none() && report.groups.is_empty() {
        report.summary = t!("view.process_cpu.saved_summary", count = format::digits(originals.len().to_string()));
    }
    report.process_cpu_originals = Some(originals);
    report.process_cpu_interval = Some(Box::new(interval));
    report
}

fn groups(point: &MssqlInstanceResourceObservation) -> Vec<InstanceResourceGroup> {
    let schedulers = &point.schedulers;
    let memory = &point.memory;
    let pending = &point.pending_io;
    let waits = &point.io_waits;
    vec![
        group(
            "schedulers",
            t!("view.instance_resources.group.schedulers"),
            vec![
                count(
                    "scheduler_population_rows",
                    t!("view.instance_resources.field.scheduler_population_rows"),
                    schedulers.population_rows,
                ),
                count("scheduler_rows", t!("view.instance_resources.field.scheduler_rows"), schedulers.observed_rows),
                count(
                    "scheduler_unknowns",
                    t!("view.instance_resources.field.scheduler_unknowns"),
                    schedulers.unknown_values,
                ),
                value("runnable_tasks", t!("view.instance_resources.field.runnable_tasks"), schedulers.runnable_tasks),
                value("worker_queue", t!("view.instance_resources.field.worker_queue"), schedulers.worker_queue),
                value(
                    "failed_worker_creations",
                    t!("view.instance_resources.field.failed_worker_creations"),
                    schedulers.failed_worker_creations,
                ),
            ],
        ),
        group(
            "process-memory",
            t!("view.instance_resources.group.process_memory"),
            vec![
                count("process_rows", t!("view.instance_resources.field.process_rows"), memory.process_rows),
                count(
                    "process_unknowns",
                    t!("view.instance_resources.field.process_unknowns"),
                    memory.unknown_process_flags,
                ),
                flag(
                    "process_physical_low",
                    t!("view.instance_resources.field.process_physical_low"),
                    memory.process_physical_low,
                ),
                flag(
                    "process_virtual_low",
                    t!("view.instance_resources.field.process_virtual_low"),
                    memory.process_virtual_low,
                ),
                value(
                    "physical_used_kib",
                    t!("view.instance_resources.field.physical_used_kib"),
                    memory.physical_used_kib,
                ),
                value(
                    "virtual_committed_kib",
                    t!("view.instance_resources.field.virtual_committed_kib"),
                    memory.virtual_committed_kib,
                ),
                value(
                    "virtual_available_kib",
                    t!("view.instance_resources.field.virtual_available_kib"),
                    memory.virtual_available_kib,
                ),
            ],
        ),
        group(
            "system-memory",
            t!("view.instance_resources.group.system_memory"),
            vec![
                count("system_rows", t!("view.instance_resources.field.system_rows"), memory.system_rows),
                count(
                    "system_unknowns",
                    t!("view.instance_resources.field.system_unknowns"),
                    memory.unknown_system_flags,
                ),
                flag("system_low", t!("view.instance_resources.field.system_low"), memory.system_low),
                value(
                    "system_total_kib",
                    t!("view.instance_resources.field.system_total_kib"),
                    memory.system_total_kib,
                ),
                value(
                    "system_available_kib",
                    t!("view.instance_resources.field.system_available_kib"),
                    memory.system_available_kib,
                ),
            ],
        ),
        group(
            "grant-waiters",
            t!("view.instance_resources.group.grant_waiters"),
            vec![
                count("grant_rows", t!("view.instance_resources.field.grant_rows"), point.grant_rows),
                count("grant_waiters", t!("view.instance_resources.field.grant_waiters"), point.grant_waiters),
            ],
        ),
        group(
            "pending-io",
            t!("view.instance_resources.group.pending_io"),
            vec![
                count("pending_io_rows", t!("view.instance_resources.field.pending_io_rows"), pending.observed_rows),
                count(
                    "pending_io_unknowns",
                    t!("view.instance_resources.field.pending_io_unknowns"),
                    pending.unknown_flags,
                ),
                value("os_pending", t!("view.instance_resources.field.os_pending"), pending.os_pending),
                value(
                    "completion_pending",
                    t!("view.instance_resources.field.completion_pending"),
                    pending.completion_pending,
                ),
            ],
        ),
        group(
            "io-waits",
            t!("view.instance_resources.group.io_waits"),
            vec![
                count(
                    "io_wait_population_rows",
                    t!("view.instance_resources.field.io_wait_population_rows"),
                    waits.population_rows,
                ),
                count(
                    "io_wait_unknown_types",
                    t!("view.instance_resources.field.io_wait_unknown_types"),
                    waits.unknown_types,
                ),
                count("io_wait_rows", t!("view.instance_resources.field.io_wait_rows"), waits.observed_rows),
                count(
                    "io_wait_unknowns",
                    t!("view.instance_resources.field.io_wait_unknowns"),
                    waits.unknown_durations,
                ),
                value("longest_wait_ms", t!("view.instance_resources.field.longest_wait_ms"), waits.longest_wait_ms),
            ],
        ),
    ]
}

fn group(key: &str, title: String, fields: Vec<InstanceResourceField>) -> InstanceResourceGroup {
    InstanceResourceGroup { key: key.into(), title, fields }
}

fn count(key: &str, label: String, value: u32) -> InstanceResourceField {
    InstanceResourceField { key: key.into(), label, value: Some(value.to_string()) }
}

fn flag(key: &str, label: String, value: Option<bool>) -> InstanceResourceField {
    InstanceResourceField { key: key.into(), label, value: value.map(|value| u8::from(value).to_string()) }
}

fn value(key: &str, label: String, value: Option<Counter>) -> InstanceResourceField {
    InstanceResourceField { key: key.into(), label, value: value.map(String::from) }
}

#[cfg(test)]
mod tests {
    use super::super::{INSTANCE_RESOURCES_SOURCE, MAX_INSTANCE_RESOURCE_SCHEDULERS};
    use super::*;
    use culprit_model::ErrorCode;
    use culprit_model::StateSourceCoverage;

    fn recorded_instance_read() -> InstanceResourceRead {
        InstanceResourceRead {
            context: ObservationReadContext::Collector {
                observed_from: "2020-01-01T11:59:59Z".into(),
                observed_until: "2020-01-01T12:00:01Z".into(),
            },
            source: StateSourceCoverage::collected(INSTANCE_RESOURCES_SOURCE.into(), 1),
            observation: Some(Box::new(
                serde_json::from_str(include_str!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../../../fixtures/instance-resources.native.json"
                )))
                .unwrap(),
            )),
            read_complete: true,
        }
    }

    fn field<'a>(report: &'a InstanceResourceReport, key: &str) -> &'a InstanceResourceField {
        report.groups.iter().flat_map(|group| &group.fields).find(|field| field.key == key).unwrap()
    }

    #[test]
    fn shared_native_points_keep_exact_independent_memory_and_io_values_without_a_database_grade() {
        let mut read = recorded_instance_read();
        let point = read.observation.as_deref_mut().unwrap();
        point.memory.process_physical_low = Some(true);
        point.pending_io.observed_rows = 3;
        point.pending_io.os_pending = Some(Counter::new(1));
        point.pending_io.completion_pending = Some(Counter::new(2));
        point.io_waits.population_rows = 1;
        point.io_waits.observed_rows = 1;
        point.io_waits.longest_wait_ms = Some(Counter::new(9_007_199_254_740_993));
        let report = explain(&read).unwrap();
        assert_eq!(report.source_state, SourceState::Collected);
        assert_eq!(report.native_populations_complete, Some(true));
        assert_eq!(field(&report, "physical_used_kib").value.as_deref(), Some("9007199254740993"));
        assert_eq!(field(&report, "virtual_committed_kib").value.as_deref(), Some("0"));
        assert_eq!(field(&report, "virtual_available_kib").value, None);
        assert_eq!(field(&report, "process_physical_low").value.as_deref(), Some("1"));
        assert_eq!(field(&report, "os_pending").value.as_deref(), Some("1"));
        assert_eq!(field(&report, "completion_pending").value.as_deref(), Some("2"));
        assert_eq!(field(&report, "longest_wait_ms").value.as_deref(), Some("9007199254740993"));
        assert_eq!(report.groups.len(), 6);
        assert_eq!(report.context, Some(read.context.clone()));
        let restored = serde_json::from_slice(&serde_json::to_vec(&read).unwrap()).unwrap();
        assert_eq!(explain(&restored).unwrap(), report);
    }

    #[test]
    fn incomplete_native_prefix_preserves_accessible_positives_without_empty_or_complete_population_claims() {
        let mut read = recorded_instance_read();
        let point = read.observation.as_deref_mut().unwrap();
        point.schedulers.population_rows = MAX_INSTANCE_RESOURCE_SCHEDULERS + 1;
        point.schedulers.runnable_tasks = Some(Counter::new(4));
        point.memory.system_low = None;
        point.memory.unknown_system_flags = 1;
        read.source = StateSourceCoverage::observed(INSTANCE_RESOURCES_SOURCE.into(), 1, false);
        let report = explain(&read).unwrap();
        assert_eq!(report.native_source, Some(read.source.clone()));
        assert_eq!(report.source_state, SourceState::Partial);
        assert_eq!(report.native_populations_complete, Some(false));
        assert_eq!(field(&report, "runnable_tasks").value.as_deref(), Some("4"));
        assert_eq!(field(&report, "system_low").value, None);
        assert!(!report.groups.is_empty());
    }

    #[test]
    fn warehouse_body_loss_is_partial_while_original_native_count_and_visibility_remain_unchanged() {
        let mut read = recorded_instance_read();
        read.observation = None;
        read.read_complete = false;
        let report = explain(&read).unwrap();
        assert_eq!(report.source_state, SourceState::Partial);
        assert_eq!(report.native_source.as_ref().unwrap().state, SourceState::Collected);
        assert_eq!(report.native_source.as_ref().unwrap().records, 1);
        assert_eq!(report.native_populations_complete, None);
        assert!(report.groups.is_empty());
        assert!(report.observed_at.is_none());
        read.source =
            StateSourceCoverage::unavailable(INSTANCE_RESOURCES_SOURCE.into(), ErrorCode::PermissionDenied, None);
        let denied = explain(&read).unwrap();
        assert_eq!(denied.source_state, SourceState::Unavailable);
        assert!(denied.groups.is_empty());
    }

    #[test]
    fn contradictory_native_totals_and_fabricated_scope_are_rejected_before_presentation() {
        let mut read = recorded_instance_read();
        read.observation.as_deref_mut().unwrap().pending_io.os_pending = Some(Counter::new(1));
        assert!(explain(&read).is_err());
        let mut read = recorded_instance_read();
        read.source.source = "another-source".into();
        assert!(explain(&read).is_err());
    }

    #[test]
    fn pool_operational_and_unavailable_snapshot_preserve_scope_and_state_downgrades() {
        let context = NativeReadContext {
            target: culprit_model::DatabaseIdentity::server(crate::ID, "shop", "fixture.invalid", 1433, None).into(),
            partition: culprit_protocol::SourcePartition::Target,
            observed_from: "2020-01-01T06:00:00Z".into(),
            observed_until: "2020-01-01T06:00:01Z".into(),
            database_writable: Some(true),
        };
        let pool = pool_operational(context.clone(), SourceState::Collected, true);
        assert_eq!(pool.context, Some(ObservationReadContext::Native { context: Box::new(context) }));
        assert_eq!(pool.source_state, SourceState::Collected);
        assert_eq!(pool.read_complete, Some(true));
        assert!(pool.limitations.iter().any(|item| item == &t!("view.pool_operational.limit.scope")));

        for (input, expected) in [
            (Some(SourceState::Collected), SourceState::Partial),
            (Some(SourceState::Empty), SourceState::Partial),
            (Some(SourceState::Partial), SourceState::Partial),
            (Some(SourceState::Unavailable), SourceState::Unavailable),
            (Some(SourceState::NotApplicable), SourceState::NotApplicable),
            (None, SourceState::Unavailable),
        ] {
            let report = unavailable_snapshot(input, None, None);
            assert_eq!(report.source_state, expected);
        }
    }
}
