//! Native request-work counters and presentation over a qualified point.

use culprit_check_kit::request_work::{RequestWorkDetails, counter_metrics};
use culprit_model::{Metric, format, key, t};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

const MAX_NATIVE_STAGE_NAME_BYTES: usize = 512;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum MysqlStageUnavailable {
    InstrumentationDisabled,
    PermissionDenied,
    Unsupported,
    NotCollected,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MysqlStageEvent {
    pub thread_id: String,
    pub event_id: String,
    pub nesting_event_id: String,
    pub nesting_event_type: String,
    pub event_name: String,
    /// Native picosecond timers have a native origin and may be unavailable for an untimed stage.
    pub timer_start_ps: Option<String>,
    pub timer_wait_ps: Option<String>,
    /// Native stage work units, not bytes or a fraction of the whole statement's completion.
    pub work_completed: Option<String>,
    pub work_estimated: Option<String>,
}

impl MysqlStageEvent {
    fn belongs_to(&self, request: &MysqlCurrentRequestWork) -> bool {
        self.thread_id == request.thread_id
            && self.nesting_event_id == request.statement_event_id
            && self.nesting_event_type == "STATEMENT"
            && positive_id(&self.event_id)
            && self.event_id != self.nesting_event_id
            && !self.event_name.is_empty()
            && self.event_name.len() <= MAX_NATIVE_STAGE_NAME_BYTES
            && !self.event_name.chars().any(char::is_control)
            && [&self.timer_start_ps, &self.timer_wait_ps, &self.work_completed, &self.work_estimated]
                .into_iter()
                .flatten()
                .all(|value| exact_counter(value))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum MysqlStageObservation {
    Observed {
        event: Box<MysqlStageEvent>,
    },
    NotObserved,
    Unavailable {
        reason: MysqlStageUnavailable,
    },
    /// A current thread's stage did not establish parentage to the selected statement event.
    Unlinked,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MysqlCurrentRequestWork {
    pub thread_id: String,
    pub statement_event_id: String,
    pub timer_start_ps: String,
    pub timer_wait_ps: Option<String>,
    pub rows_examined: Option<String>,
    pub rows_sent: Option<String>,
    pub created_tmp_tables: Option<String>,
    pub created_tmp_disk_tables: Option<String>,
    pub sort_merge_passes: Option<String>,
    pub stage: MysqlStageObservation,
}

impl MysqlCurrentRequestWork {
    pub fn is_valid(&self) -> bool {
        positive_id(&self.thread_id)
            && positive_id(&self.statement_event_id)
            && exact_counter(&self.timer_start_ps)
            && [
                &self.timer_wait_ps,
                &self.rows_examined,
                &self.rows_sent,
                &self.created_tmp_tables,
                &self.created_tmp_disk_tables,
                &self.sort_merge_passes,
            ]
            .into_iter()
            .flatten()
            .all(|value| exact_counter(value))
            && match &self.stage {
                MysqlStageObservation::Observed { event } => event.belongs_to(self),
                _ => true,
            }
    }
}

fn exact_counter(value: &str) -> bool {
    culprit_model::Counter::parse(value).is_ok()
}

fn positive_id(value: &str) -> bool {
    culprit_model::Counter::parse(value).is_ok_and(|number| number.get() > 0)
}
const PICOSECONDS_PER_MILLISECOND: f64 = 1_000_000_000.0;

pub fn limitations() -> [String; 2] {
    [t!("view.current_request_work.limit.temporary"), t!("view.current_request_work.limit.timers")]
}

pub fn limitations_before_statement<'a>(
    rows: impl Iterator<Item = (bool, &'a MysqlCurrentRequestWork)> + Clone,
    out: &mut Vec<String>,
) {
    if rows.clone().any(|(session_database, _)| session_database) {
        out.push(t!("view.current_request_work.limit.session_database"));
    }
    if rows.into_iter().any(|(_, work)| work.rows_examined.as_deref() == Some("0")) {
        out.push(t!("view.current_request_work.limit.rows_examined"));
    }
}

pub fn limitations_after_statement<'a>(
    mut rows: impl Iterator<Item = &'a MysqlCurrentRequestWork>,
    out: &mut Vec<String>,
) {
    if rows.any(|work| matches!(work.stage, MysqlStageObservation::Observed { .. })) {
        out.push(t!("view.current_request_work.limit.stage"));
    }
}

pub fn details(native: &MysqlCurrentRequestWork) -> RequestWorkDetails {
    let mut explanation = vec![explain_counters(native), explain_stage(&native.stage)];
    if matches!(&native.stage, MysqlStageObservation::Observed { event } if event.timer_wait_ps.is_none()) {
        explanation.push(t!("view.current_request_work.stage.untimed"));
    }
    RequestWorkDetails {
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
