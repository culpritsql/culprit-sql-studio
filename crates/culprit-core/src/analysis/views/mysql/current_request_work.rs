//! Interpret the counters and parent-linked stage of a Performance Schema statement event.
use crate::analysis::views::current_request_work::{Details, build_entry, counter_metrics};
use crate::{
    CurrentRequestWorkEntry, Observation, ObservationBody,
    facts::{EngineFact, MysqlFact},
    telemetry::*,
};
use culprit_model::{Metric, Result, format, key, t};

const PICOSECONDS_PER_MILLISECOND: f64 = 1_000_000_000.0;

pub(crate) fn profile_limitations(profile: CurrentRequestWorkProfile, out: &mut Vec<String>) {
    if profile == CurrentRequestWorkProfile::MysqlStatementEvent {
        out.extend([t!("view.current_request_work.limit.temporary"), t!("view.current_request_work.limit.timers")]);
    }
}

fn mysql_row(row: &Observation) -> Option<&MysqlCurrentRequestWorkObservation> {
    match &row.body {
        ObservationBody::Engine(EngineFact::Mysql(MysqlFact::CurrentRequestWork(obs))) => Some(obs.as_ref()),
        _ => None,
    }
}

pub(crate) fn observation_limitations_before_statement(observations: &[Observation], out: &mut Vec<String>) {
    if observations.iter().filter_map(mysql_row).any(|row| row.scope == ActivityScopeBasis::SessionDatabase) {
        out.push(t!("view.current_request_work.limit.session_database"));
    }
    if observations.iter().filter_map(mysql_row).any(|row| row.work.rows_examined.as_deref() == Some("0")) {
        out.push(t!("view.current_request_work.limit.rows_examined"));
    }
}

pub(crate) fn observation_limitations_after_statement(observations: &[Observation], out: &mut Vec<String>) {
    if observations
        .iter()
        .filter_map(mysql_row)
        .any(|row| matches!(row.work.stage, MysqlStageObservation::Observed { .. }))
    {
        out.push(t!("view.current_request_work.limit.stage"));
    }
}

pub(crate) fn try_entry(body: &ObservationBody) -> Option<Result<CurrentRequestWorkEntry>> {
    let ObservationBody::Engine(EngineFact::Mysql(MysqlFact::CurrentRequestWork(row))) = body else {
        return None;
    };
    Some(row.key().map(|observation_key| {
        build_entry(
            observation_key,
            row.observed_at.clone(),
            row.actor.clone(),
            row.database.clone(),
            row.scope,
            row.statement_identity.clone(),
            row.statement.clone(),
            None,
            details(&row.work),
        )
    }))
}

fn details(native: &MysqlCurrentRequestWork) -> Details {
    let mut explanation = vec![explain_counters(native), explain_stage(&native.stage)];
    if matches!(&native.stage, MysqlStageObservation::Observed { event } if event.timer_wait_ps.is_none()) {
        explanation.push(t!("view.current_request_work.stage.untimed"));
    }
    Details {
        explanation: explanation.join(" "),
        metrics: metrics(native),
        investigation: t!("view.current_request_work.investigate"),
        verify: t!("view.current_request_work.verify"),
    }
}

fn explain_counters(native: &MysqlCurrentRequestWork) -> String {
    let temporary = [&native.created_tmp_tables, &native.created_tmp_disk_tables]
        .into_iter()
        .any(|value| value.as_deref().is_some_and(|value| value != "0"));
    let sort = native.sort_merge_passes.as_deref().is_some_and(|value| value != "0");
    match (temporary, sort) {
        (true, true) => t!("view.current_request_work.entry.mixed"),
        (true, false) => t!("view.current_request_work.entry.temporary"),
        (false, true) => t!("view.current_request_work.entry.sort"),
        (false, false) => t!("view.current_request_work.entry.observed"),
    }
}

fn explain_stage(stage: &MysqlStageObservation) -> String {
    match stage {
        MysqlStageObservation::Observed { event } => describe_observed_stage(event),
        MysqlStageObservation::NotObserved => t!("view.current_request_work.stage.not_observed"),
        MysqlStageObservation::Unlinked => t!("view.current_request_work.stage.unlinked"),
        MysqlStageObservation::Unavailable { reason } => match reason {
            MysqlStageUnavailable::InstrumentationDisabled => t!("view.current_request_work.stage.disabled"),
            MysqlStageUnavailable::PermissionDenied => t!("view.current_request_work.stage.denied"),
            MysqlStageUnavailable::Unsupported => t!("view.current_request_work.stage.unsupported"),
            MysqlStageUnavailable::NotCollected => t!("view.current_request_work.stage.not_collected"),
        },
    }
}

/// These native stage instruments specifically identify work on a disk temporary table.
/// In-memory copies, DDL copying and sort stages have different meanings.
fn describe_observed_stage(event: &MysqlStageEvent) -> String {
    const DISK_TEMP_STAGES: [&str; 4] = [
        "stage/sql/Copying to tmp table on disk",
        "stage/sql/converting HEAP to ondisk",
        "stage/sql/converting HEAP to Aria",
        "stage/sql/converting HEAP to MyISAM",
    ];
    if !DISK_TEMP_STAGES.iter().any(|name| event.event_name.eq_ignore_ascii_case(name)) {
        return t!("view.current_request_work.stage.observed");
    }
    let elapsed = event.timer_wait_ps.as_deref().and_then(|ps| ps.parse::<u64>().ok());
    match elapsed {
        Some(ps) => t!(
            "view.current_request_work.stage.disk_temp_timed",
            elapsed = format::duration(ps as f64 / PICOSECONDS_PER_MILLISECOND)
        ),
        None => t!("view.current_request_work.stage.disk_temp"),
    }
}

fn metrics(native: &MysqlCurrentRequestWork) -> Vec<Metric> {
    let mut metrics = vec![
        Metric::said_text(key!("view.current_request_work.metric.thread_id"), format::digits(native.thread_id.clone())),
        Metric::said_text(
            key!("view.current_request_work.metric.statement_event_id"),
            format::digits(native.statement_event_id.clone()),
        ),
        Metric::said_text(
            key!("view.current_request_work.metric.timer_start_ps"),
            format::digits(native.timer_start_ps.clone()),
        ),
    ];
    metrics.extend(counter_metrics([
        (key!("view.current_request_work.metric.timer_wait_ps"), &native.timer_wait_ps),
        (key!("view.current_request_work.metric.rows_examined"), &native.rows_examined),
        (key!("view.current_request_work.metric.rows_sent"), &native.rows_sent),
        (key!("view.current_request_work.metric.created_tmp_tables"), &native.created_tmp_tables),
        (key!("view.current_request_work.metric.created_tmp_disk_tables"), &native.created_tmp_disk_tables),
        (key!("view.current_request_work.metric.sort_merge_passes"), &native.sort_merge_passes),
    ]));
    if let MysqlStageObservation::Observed { event } = &native.stage {
        metrics.extend([
            Metric::said_text(key!("view.current_request_work.metric.stage_name"), &event.event_name),
            Metric::said_text(
                key!("view.current_request_work.metric.stage_event_id"),
                format::digits(event.event_id.clone()),
            ),
            Metric::said_text(
                key!("view.current_request_work.metric.stage_parent_event_id"),
                format::digits(event.nesting_event_id.clone()),
            ),
        ]);
        metrics.extend(counter_metrics([
            (key!("view.current_request_work.metric.stage_timer_start_ps"), &event.timer_start_ps),
            (key!("view.current_request_work.metric.stage_timer_wait_ps"), &event.timer_wait_ps),
            (key!("view.current_request_work.metric.stage_work_completed"), &event.work_completed),
            (key!("view.current_request_work.metric.stage_work_estimated"), &event.work_estimated),
        ]));
    }
    metrics
}
