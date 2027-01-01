//! Per-scheduler context is independent of the aggregate resource point and identifies no database cause.
use std::collections::BTreeSet;

use culprit_model::{
    Error, MeasurementScope, ResetMarker, Result, SharedResourceKind, SourceOutcome, SourceState, StateSourceCoverage,
    coverage::consistent_source,
    format,
    i18n::{Message, MessageValue},
    locate_error,
    measurement::CounterUnit,
    message,
    native_counters::{CounterNature, NativeCounterSet},
    t,
};
use culprit_protocol::{CollectionStop, CollectionTarget, NativeReadContext, ObservationReadContext};

use super::{SchedulerEntry, SchedulerField, SchedulerFieldAvailability, SchedulerReport, SchedulerUnqualifiedValue};
use crate::resources::{
    native_fields::{MssqlNativeFieldKind, MssqlNativeFieldValue},
    schedulers::{MAX_MSSQL_SCHEDULERS, MSSQL_SCHEDULER_FIELDS, MssqlSchedulerPoint},
};

pub const MAX_PRESENTED_SCHEDULERS: usize = 256;

pub fn explain_source_samples(
    context: NativeReadContext,
    coverage: &StateSourceCoverage,
    samples: &[&NativeCounterSet],
    read_complete: bool,
    pool: Option<&crate::resources::pool::MssqlPoolCurrentAuthority>,
) -> Result<SchedulerReport> {
    let valid_source = match pool {
        Some(authority) => {
            authority.native.as_ref().is_some_and(|native| samples.is_empty() || native.before.observed().is_some())
                && authority.matches_context(&context)
                && samples.iter().all(|sample| authority.accepts_counter_set(&coverage.source, sample))
        }
        None => valid_owner(&context),
    };
    if !valid_source
        || !coverage.is_valid()
        || coverage.source != crate::read_sources::resources::SCHEDULERS.id
        || coverage.records as usize > MAX_MSSQL_SCHEDULERS
        || samples.len() > coverage.records as usize
        || read_complete && samples.len() != coverage.records as usize
        || !samples.is_empty() && !matches!(coverage.state, SourceState::Collected | SourceState::Partial)
    {
        return Err(locate_error!(invalid()));
    }
    let mut report = render(samples, coverage.state)?;
    report.context = Some(ObservationReadContext::Native { context: Box::new(context.clone()) });
    report.native_source = Some(coverage.clone());
    report.native_rows = Some(coverage.records);
    report.read_complete = Some(read_complete);
    report.source_reason = coverage.failure_message(|_| message!("view.schedulers.source_error")).map(Into::into);
    if !read_complete && matches!(coverage.state, SourceState::Collected | SourceState::Empty | SourceState::Partial) {
        report.source_state = SourceState::Partial;
        report.limitations.push(t!("view.schedulers.limit.read"));
    }
    if !context.has_qualified_local_owner() {
        report.limitations.push(t!("view.schedulers.limit.owner"));
    }
    if let Some(native) = pool.and_then(|authority| authority.native.as_deref()) {
        report.limitations.extend(native.before.limitations().iter().map(Message::render));
    }
    qualify(&mut report);
    Ok(report)
}

pub(super) fn explain_snapshot_samples(
    samples: &[&NativeCounterSet],
    source: Option<&SourceOutcome>,
) -> Result<SchedulerReport> {
    let source_name = crate::read_sources::resources::SCHEDULERS.id;
    if !consistent_source(source, samples.iter().map(|_| source_name)) {
        return Err(locate_error!(invalid()));
    }
    let mut report = render(samples, source.map_or(SourceState::Unavailable, |source| source.state))?;
    report.source_reason = source.and_then(SourceOutcome::report_reason);
    report.limitations.push(t!("view.schedulers.limit.original"));
    if samples.is_empty() && matches!(report.source_state, SourceState::Collected | SourceState::Partial) {
        report.source_state = SourceState::Partial;
        report.limitations.push(t!("view.schedulers.limit.read"));
    }
    qualify(&mut report);
    Ok(report)
}

fn valid_owner(context: &NativeReadContext) -> bool {
    context.is_valid()
        && matches!(&context.target, CollectionTarget::Shared(resource)
        if resource.engine == crate::ID && resource.kind == SharedResourceKind::Instance)
}

pub fn render(samples: &[&NativeCounterSet], state: SourceState) -> Result<SchedulerReport> {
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
    keyed_points.sort_by_key(|(point, _)| point.urgency());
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
        scope: MeasurementScope::Server,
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
    const _: () = assert!(MSSQL_SCHEDULER_FIELDS.len() == SchedulerEntry::MAX_FIELDS + 1);
    let mut fields = Vec::with_capacity(SchedulerEntry::MAX_FIELDS);
    for field in MSSQL_SCHEDULER_FIELDS.iter().filter(|field| !matches!(field.kind, MssqlNativeFieldKind::Identity)) {
        let (value, unqualified, availability) = match point.field(field)? {
            MssqlNativeFieldValue::Observed(value) => (Some(value.into()), None, SchedulerFieldAvailability::Observed),
            MssqlNativeFieldValue::Counter(value) => {
                (Some(value.to_string()), None, SchedulerFieldAvailability::Observed)
            }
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
                MssqlNativeFieldKind::UnqualifiedCounter { required_global_trace_flag, .. } => Some(message!(
                    "view.schedulers.counter.instrumentation",
                    flag = MessageValue::Digits(required_global_trace_flag.to_string())
                )),
                _ => explanation(field.name, unit, nature),
            }
            .map(Into::into),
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

fn explanation(name: &str, unit: Option<CounterUnit>, nature: Option<CounterNature>) -> Option<Message> {
    match name {
        "queued_disk_io_count" => Some(message!("view.schedulers.counter.queued_io")),
        "total_enqueued_tasks" => Some(message!("view.schedulers.counter.enqueued")),
        "total_signal_time" => Some(message!("view.schedulers.counter.signal")),
        "total_waits_completed" => Some(message!("view.schedulers.counter.waits_completed")),
        "total_completed_tasks" => Some(message!("view.schedulers.counter.removed")),
        _ => match (unit, nature) {
            (Some(CounterUnit::Unknown), _) => Some(message!("view.schedulers.counter.unknown")),
            (_, Some(CounterNature::Cumulative)) => Some(message!("view.schedulers.counter.cumulative")),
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

pub fn invalid_report() -> SchedulerReport {
    let mut report = empty(SourceState::Unavailable);
    report.limitations.push(t!("view.schedulers.invalid"));
    qualify(&mut report);
    report
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use culprit_check_kit::incident_limit::Extent;
    use culprit_model::{
        ErrorCode, NativeIdentity, SharedResourceIdentity,
        native_counters::{MeasurementValue, NativeCounterSample},
    };
    use culprit_protocol::SourcePartition;

    use super::*;
    use crate::resources::MSSQL_SCHEDULER_OBJECT;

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

    fn context() -> NativeReadContext {
        let owner = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("private-scheduler-namespace"),
            native: NativeIdentity::new("private-scheduler-instance"),
        };
        NativeReadContext {
            target: CollectionTarget::Shared(owner.clone()),
            partition: SourcePartition::InstanceLocal {
                member: Some(owner),
                epoch: Some("private-process-epoch".into()),
            },
            database_writable: None,
            observed_from: "2020-01-01T00:00:00Z".into(),
            observed_until: "2020-01-01T00:00:01Z".into(),
        }
    }

    fn explain(rows: u32, samples: &[NativeCounterSet], complete: bool) -> Result<SchedulerReport> {
        let coverage = StateSourceCoverage::collected(crate::read_sources::resources::SCHEDULERS.id.into(), rows);
        let refs = samples.iter().collect::<Vec<_>>();
        explain_source_samples(context(), &coverage, &refs, complete, None)
    }

    fn field<'a>(report: &'a SchedulerReport, name: &str) -> &'a SchedulerField {
        report.entries[0].fields.iter().find(|field| field.native_name == name).unwrap()
    }

    #[test]
    fn original_scheduler_rows_preserve_local_identity_all_native_states_exact_values_and_separate_source_bounds() {
        let report = explain(1, &[sample(0)], true).unwrap();
        assert_eq!(report.entries[0].scheduler_id, "0");
        assert_eq!(report.native_rows, Some(1));
        assert_eq!(report.observed_rows, 1);
        assert_eq!(report.native_source.as_ref().unwrap().source, crate::read_sources::resources::SCHEDULERS.id);
        assert_eq!(report.context.as_ref().unwrap().bounds(), ("2020-01-01T00:00:00Z", "2020-01-01T00:00:01Z"));
        assert_eq!(field(&report, "status").value.as_deref(), Some("HIDDEN ONLINE"));
        assert_eq!(field(&report, "work_queue_count").value.as_deref(), Some("9007199254740993"));
        assert_eq!(field(&report, "pending_disk_io_count").value.as_deref(), Some("0"));
        assert_eq!(field(&report, "total_cpu_usage_ms").unit, Some(CounterUnit::Milliseconds));
        assert_eq!(field(&report, "total_cpu_usage_ms").nature, Some(CounterNature::Cumulative));
        assert_eq!(field(&report, "total_cpu_usage_ms").reset, Some(ResetMarker::Unknown));
        assert_eq!(field(&report, "yield_count").unit, Some(CounterUnit::Unknown));
        assert_eq!(report.entries[0].fields.len(), SchedulerEntry::MAX_FIELDS);
        assert!(report.limitations.contains(&t!("view.schedulers.limit.scope")));
        assert!(!report.entries[0].fields.iter().any(|field| field.native_name.contains("percent")));
    }

    #[test]
    fn only_a_visible_online_scheduler_with_a_positive_typed_worker_queue_can_trigger_followup() {
        use crate::resources::schedulers::waiting_for_a_worker;

        let mut row = sample(0);
        row.properties.insert("is_online".into(), "1".into());
        assert!(waiting_for_a_worker(&row).is_none(), "the scheduler is hidden");
        row.properties.insert("status".into(), "VISIBLE ONLINE".into());
        assert_eq!(
            waiting_for_a_worker(&row),
            Some(Extent::times(9_007_199_254_740_993)),
            "and nobody measured a time"
        );
        row.properties.insert("is_online".into(), "0".into());
        assert!(waiting_for_a_worker(&row).is_none(), "the online flag is required");

        row.properties.insert("is_online".into(), "1".into());
        row.counters.iter_mut().find(|c| c.key == "work_queue_count").unwrap().value = MeasurementValue::count(0);
        assert_eq!(waiting_for_a_worker(&row), Some(Extent::times(0)), "nobody waits here");
        row.counters.retain(|c| c.key != "work_queue_count");
        let unknown = Some(Extent::default());
        assert_eq!(waiting_for_a_worker(&row), unknown, "an undeclared gap is malformed");
        row.properties.insert("native_null_columns".into(), r#"["work_queue_count"]"#.into());
        assert_eq!(waiting_for_a_worker(&row), unknown, "native null supplies no count");
        row.properties.insert("work_queue_count".into(), "2".into());
        assert_eq!(waiting_for_a_worker(&row), unknown, "text cannot replace a counter");
    }

    #[test]
    fn native_null_column_unavailability_and_measured_zero_have_different_typed_output() {
        let mut sample = sample(0);
        sample.properties.remove("failed_to_create_worker");
        sample.properties.insert("native_null_columns".into(), "[\"failed_to_create_worker\"]".into());
        sample.counters.retain(|counter| counter.key != "ideal_workers_limit");
        sample.properties.insert("unavailable_columns".into(), "[\"ideal_workers_limit\"]".into());
        let report = explain(1, &[sample], true).unwrap();
        assert_eq!(field(&report, "failed_to_create_worker").availability, SchedulerFieldAvailability::NativeNull);
        assert_eq!(field(&report, "ideal_workers_limit").availability, SchedulerFieldAvailability::ColumnUnavailable);
        assert_eq!(field(&report, "pending_disk_io_count").availability, SchedulerFieldAvailability::Observed);
        assert!(field(&report, "failed_to_create_worker").value.is_none());
        assert!(field(&report, "ideal_workers_limit").value.is_none());
    }

    #[test]
    fn missing_retained_rows_stay_partial_and_do_not_replace_original_native_population_with_zero() {
        let report = explain(2, &[sample(0)], false).unwrap();
        assert_eq!(report.source_state, SourceState::Partial);
        assert_eq!(report.native_source.as_ref().unwrap().state, SourceState::Collected);
        assert_eq!(report.native_rows, Some(2));
        assert_eq!(report.observed_rows, 1);
        assert_eq!(report.read_complete, Some(false));
        let absent = explain(2, &[], false).unwrap();
        assert_eq!(absent.source_state, SourceState::Partial);
        assert!(absent.entries.is_empty());
        assert!(explain(2, &[], true).is_err());
    }

    #[test]
    fn denied_source_remains_unavailable_independently_of_other_successful_native_families() {
        let coverage = StateSourceCoverage::unavailable(
            crate::read_sources::resources::SCHEDULERS.id.into(),
            ErrorCode::PermissionDenied,
            None,
        );
        let report = explain_source_samples(context(), &coverage, &[], true, None).unwrap();
        assert_eq!(report.source_state, SourceState::Unavailable);
        assert_eq!(report.native_rows, Some(0));
        assert!(report.entries.is_empty());
        assert_eq!(report.native_source.as_ref().unwrap().error_code, Some(ErrorCode::PermissionDenied));
        assert!(report.source_reason.is_some());
    }

    #[test]
    fn a_pool_whose_schedulers_nobody_may_see_names_the_right_and_counts_nobody() {
        let (from, until) = ("2026-01-01T00:00:00Z", "2026-01-01T00:00:01Z");
        let hidden = crate::resources::pool::fixture::of_process(from, until, None);
        let context = NativeReadContext {
            target: CollectionTarget::Shared(hidden.before.pool.clone()),
            partition: hidden.partition(),
            observed_from: from.into(),
            observed_until: until.into(),
            database_writable: Some(true),
        };
        let failure = culprit_model::SourceFailure::missing(crate::rights::POOL_STATE.named);
        let coverage =
            StateSourceCoverage::unavailable(crate::read_sources::resources::SCHEDULERS.id.into(), failure, None);
        let report = explain_source_samples(context, &coverage, &[], true, Some(&hidden)).unwrap();
        assert_eq!((report.source_state, report.entries.len()), (SourceState::Unavailable, 0));
        assert_eq!(report.summary, t!("view.schedulers.summary.unavailable"), "that isn't an empty queue");
        assert!(report.source_reason.unwrap().contains("##MS_ServerStateReader##"));
        assert!(report.limitations.contains(&t!("view.pool_operational.limit.visibility")));
    }

    #[test]
    fn of_hundreds_the_scheduler_with_the_longest_queue_is_never_the_one_that_is_cut() {
        let busy = |id, waiting, runnable| {
            let mut sample = crate::resources::schedulers::fixture::with_waiting(id, waiting);
            let ready = sample.counters.iter_mut().find(|counter| counter.key == "runnable_tasks_count").unwrap();
            ready.value = MeasurementValue::count(runnable);
            sample
        };
        let samples: Vec<_> = (0..400)
            .map(|id| match id {
                399 => busy(id, 12, 0),
                398 => busy(id, 3, 90),
                397 => busy(id, 0, 40),
                _ => busy(id, 0, 0),
            })
            .collect();
        let report = render(&samples.iter().collect::<Vec<_>>(), SourceState::Collected).unwrap();
        let named: Vec<_> = report.entries.iter().map(|entry| entry.scheduler_id.as_str()).collect();
        assert_eq!(named[..5], ["399", "398", "397", "0", "1"]);
        assert_eq!((named.len(), report.observed_rows), (MAX_PRESENTED_SCHEDULERS, 400));
    }

    #[test]
    fn duplicate_or_invalid_tail_rows_are_rejected_before_the_presentation_cap() {
        let mut samples = (0..=MAX_PRESENTED_SCHEDULERS).map(|id| sample(id as u32)).collect::<Vec<_>>();
        let refs = samples.iter().collect::<Vec<_>>();
        let report = render(&refs, SourceState::Collected).unwrap();
        assert_eq!(report.observed_rows, 257);
        assert_eq!(report.presented_rows, 256);
        assert!(report.entries_limited);
        let last = samples.len() - 1;
        samples[last] = samples[0].clone();
        assert!(render(&samples.iter().collect::<Vec<_>>(), SourceState::Collected).is_err());
        samples[last] = sample(last as u32);
        samples[last].properties.insert("unknown-private-label".into(), "private SQL canary".into());
        assert!(render(&samples.iter().collect::<Vec<_>>(), SourceState::Collected).is_err());
    }

    #[test]
    fn modern_counters_keep_native_populations_while_unqualified_zero_and_positive_spinlock_values_are_withheld() {
        for value in ["0", "7"] {
            let mut sample = sample(0);
            for field in MSSQL_SCHEDULER_FIELDS
                .iter()
                .filter(|field| matches!(field.kind, MssqlNativeFieldKind::UnqualifiedCounter { .. }))
            {
                sample.properties.insert(field.name.into(), value.into());
            }
            let report = explain(1, &[sample], true).unwrap();
            for name in ["spinlock_wait_time_ms", "spinlock_max_wait_time_ms", "spinlock_wait_count"] {
                let field = field(&report, name);
                assert_eq!(field.availability, SchedulerFieldAvailability::InstrumentationUnqualified);
                assert!(field.value.is_none());
                let raw = field.unqualified.as_ref().unwrap();
                assert_eq!(raw.native_value, value);
                assert_eq!(raw.required_global_trace_flag, 8134);
                assert!(field.explanation.as_ref().unwrap().contains("8134"));
            }
            assert_eq!(field(&report, "queued_disk_io_count").nature, Some(CounterNature::Gauge));
            assert_eq!(field(&report, "total_signal_time").unit, Some(CounterUnit::Milliseconds));
            assert_eq!(field(&report, "total_signal_time").reset, Some(ResetMarker::Unknown));
            assert_eq!(
                field(&report, "total_completed_tasks").explanation.as_deref(),
                Some(t!("view.schedulers.counter.removed").as_str())
            );
        }
    }
}
