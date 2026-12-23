//! Native request-work counters and presentation over a qualified point.

use crate::{
    activity, invalid,
    reads::{Flavor, NativeEvidenceRow},
};
use culprit_check_kit::request_work::{RequestWorkDetails, RequestWorkGuidance, counter_metrics};
use culprit_model::{
    ActivityKey, ActivityScopeBasis, Metric, NativeIdentity, Result, format, key, plan::DefinitionPayload,
    time::canonical_time,
};
use culprit_model::{
    i18n::{Message, MessageValue, ReportText},
    message,
};
use culprit_protocol::request_work::{
    FocusedRequestRead, RequestOrigin, RequestWorkEvidence, RequestWorkPoint, redact_request_statement,
    request_work_key, valid_request_work_fields,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

const MAX_NATIVE_STAGE_NAME_BYTES: usize = 512;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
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
            && activity::positive_id(&self.event_id).is_some()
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
        activity::positive_id(&self.thread_id).is_some()
            && activity::positive_id(&self.statement_event_id).is_some()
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

const PICOSECONDS_PER_MILLISECOND: f64 = 1_000_000_000.0;

pub fn guidance<'a>(
    mut rows: impl Iterator<Item = &'a MysqlCurrentRequestWorkObservation> + Clone,
) -> RequestWorkGuidance {
    let mut guidance = RequestWorkGuidance::new(message!("view.current_request_work.summary.not_observed"));
    guidance.measurements = vec![
        ReportText::from(message!("view.current_request_work.limit.temporary")),
        ReportText::from(message!("view.current_request_work.limit.timers")),
    ];
    if rows.clone().any(|row| row.scope == ActivityScopeBasis::SessionDatabase) {
        guidance.counters.push(ReportText::from(message!("view.current_request_work.limit.session_database")));
    }
    if rows.clone().any(|row| row.work.rows_examined.as_deref() == Some("0")) {
        guidance.counters.push(ReportText::from(message!("view.current_request_work.limit.rows_examined")));
    }
    if rows.any(|row| matches!(row.work.stage, MysqlStageObservation::Observed { .. })) {
        guidance.stages.push(ReportText::from(message!("view.current_request_work.limit.stage")));
    }
    guidance
}

impl culprit_check_kit::request_work::ExplainRequestWork for MysqlCurrentRequestWorkObservation {
    fn explain_request_work(&self) -> RequestWorkDetails {
        let native = &self.work;
        let mut explanation = vec![explain_counters(native), explain_stage(&native.stage)];
        if matches!(&native.stage, MysqlStageObservation::Observed { event } if event.timer_wait_ps.is_none()) {
            explanation.push(message!("view.current_request_work.stage.untimed"));
        }
        RequestWorkDetails {
            title: None,
            explanation: Message::paragraph(explanation).into(),
            metrics: metrics(native),
            investigation: message!("view.current_request_work.investigate").into(),
            verify: message!("view.current_request_work.verify").into(),
        }
    }
}

fn explain_counters(native: &MysqlCurrentRequestWork) -> Message {
    let temporary = [&native.created_tmp_tables, &native.created_tmp_disk_tables]
        .into_iter()
        .any(|value| value.as_deref().is_some_and(|value| value != "0"));
    let sort = native.sort_merge_passes.as_deref().is_some_and(|value| value != "0");
    match (temporary, sort) {
        (true, true) => message!("view.current_request_work.entry.mixed"),
        (true, false) => message!("view.current_request_work.entry.temporary"),
        (false, true) => message!("view.current_request_work.entry.sort"),
        (false, false) => message!("view.current_request_work.entry.observed"),
    }
}

fn explain_stage(stage: &MysqlStageObservation) -> Message {
    match stage {
        MysqlStageObservation::Observed { event } => describe_observed_stage(event),
        MysqlStageObservation::NotObserved => message!("view.current_request_work.stage.not_observed"),
        MysqlStageObservation::Unlinked => message!("view.current_request_work.stage.unlinked"),
        MysqlStageObservation::Unavailable { reason } => match reason {
            MysqlStageUnavailable::InstrumentationDisabled => message!("view.current_request_work.stage.disabled"),
            MysqlStageUnavailable::PermissionDenied => message!("view.current_request_work.stage.denied"),
            MysqlStageUnavailable::Unsupported => message!("view.current_request_work.stage.unsupported"),
            MysqlStageUnavailable::NotCollected => message!("view.current_request_work.stage.not_collected"),
        },
    }
}

/// These native stage instruments specifically identify work on a disk temporary table.
/// In-memory copies, DDL copying and sort stages have different meanings.
fn describe_observed_stage(event: &MysqlStageEvent) -> Message {
    const DISK_TEMP_STAGES: [&str; 4] = [
        "stage/sql/Copying to tmp table on disk",
        "stage/sql/converting HEAP to ondisk",
        "stage/sql/converting HEAP to Aria",
        "stage/sql/converting HEAP to MyISAM",
    ];
    if !DISK_TEMP_STAGES.iter().any(|name| event.event_name.eq_ignore_ascii_case(name)) {
        return message!("view.current_request_work.stage.observed");
    }
    let elapsed = event.timer_wait_ps.as_deref().and_then(|ps| ps.parse::<u64>().ok());
    match elapsed {
        Some(ps) => message!(
            "view.current_request_work.stage.disk_temp_timed",
            elapsed = MessageValue::Duration(ps as f64 / PICOSECONDS_PER_MILLISECOND)
        ),
        None => message!("view.current_request_work.stage.disk_temp"),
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

pub fn matches_identity(actor: &ActivityKey, scope: ActivityScopeBasis, statement: &NativeIdentity) -> bool {
    matches!(scope, ActivityScopeBasis::RequestDatabase | ActivityScopeBasis::SessionDatabase)
        && activity::matches_statement(actor, statement)
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MysqlCurrentRequestWorkObservation {
    pub observed_at: String,
    pub actor: ActivityKey,
    pub database: String,
    /// Request schema and session default schema are different source facts.
    pub scope: ActivityScopeBasis,
    pub statement_identity: NativeIdentity,
    pub statement: DefinitionPayload,
    pub work: Box<MysqlCurrentRequestWork>,
}

impl RequestWorkEvidence for MysqlCurrentRequestWorkObservation {
    const ENGINE: culprit_model::EngineId = crate::ID;

    fn point_in(&self, _context: &culprit_protocol::NativeReadContext) -> Option<RequestWorkPoint<'_>> {
        self.is_valid().then_some(RequestWorkPoint {
            scope: self.scope,
            statement: &self.statement,
            database: &self.database,
            actor: &self.actor,
            statement_identity: &self.statement_identity,
            observed_at: &self.observed_at,
        })
    }
}

impl MysqlCurrentRequestWorkObservation {
    pub fn is_valid(&self) -> bool {
        valid_request_work_fields(&self.observed_at, &self.actor, &self.database, self.scope, &self.statement)
            && matches_identity(&self.actor, self.scope, &self.statement_identity)
            && self.work.is_valid()
            && self.actor.session.generation == self.work.thread_id
            && self.actor.request.as_ref().is_some_and(|request| {
                request.id == self.work.statement_event_id && request.generation == self.work.timer_start_ps
            })
    }

    pub fn key(&self) -> Result<String> {
        request_work_key(self.is_valid(), &self.actor, &self.statement_identity, &self.database, self.scope)
    }

    pub fn redact(&mut self, grammar: &culprit_model::GrammarProfile) {
        redact_request_statement(&mut self.statement, grammar);
    }
}

pub type MysqlCurrentRequestRead = FocusedRequestRead<MysqlCurrentRequestWorkObservation>;

/// What the originating live reader can report after confirming the read stopped.
#[derive(Default)]
pub struct MysqlProgress {
    pub session: String,
    pub taken_at: String,
    pub running: Option<bool>,
    pub state: Option<String>,
    pub wait: Option<String>,
    pub elapsed_ms: Option<f64>,
    pub rows_examined: Option<f64>,
    pub statement: Option<String>,
    pub plan: Option<culprit_model::plan::PlanWire<culprit_model::plan::NoNativePlanFacts>>,
    pub nodes: Vec<culprit_model::actual::NodeProgress>,
    pub phase: Option<String>,
    pub phase_fraction: Option<f64>,
    pub note: Option<String>,
    pub current_work: Option<Box<MysqlCurrentRequestRead>>,
    pub session_context: Option<Box<culprit_protocol::activity::SessionProgressContext>>,
}

impl MysqlProgress {
    pub fn unobserved(session: &str, taken_at: String) -> Self {
        Self { session: session.into(), taken_at, ..Default::default() }
    }
}

pub fn valid_current_request_read(read: &MysqlCurrentRequestRead, origin: Option<RequestOrigin<'_>>) -> bool {
    read.context.target.engine() == crate::ID
        && read.outcome.fits_context(origin, &read.context)
        && read.coverage.is_valid()
        && read.coverage.source == crate::reads::sources::CURRENT_REQUEST_WORK.name
        && read.outcome.fits_coverage(read.coverage.records, read.coverage.state)
        && (read.context.has_qualified_local_owner() || !read.coverage.complete_scope)
        && read.observations.len() == read.coverage.records as usize
        && read.observations.iter().all(|point| read.outcome.matches_work(origin, &read.context, point))
}

pub fn statement_query() -> String {
    activity::selected_request_query(
        "NULL AS info,
        CASE WHEN OCTET_LENGTH(e.SQL_TEXT) <= ? THEN e.SQL_TEXT ELSE NULL END AS sql_text,
        OCTET_LENGTH(e.SQL_TEXT) AS sql_text_bytes,
        e.ROWS_EXAMINED AS rows_examined, e.ROWS_SENT AS rows_sent,
        e.CREATED_TMP_TABLES AS created_tmp_tables, e.CREATED_TMP_DISK_TABLES AS created_tmp_disk_tables,
        e.SORT_MERGE_PASSES AS sort_merge_passes",
        2,
    )
}

pub fn stage_query(flavor: Flavor, version: &str) -> String {
    let work = if flavor == Flavor::Mysql && culprit_model::version_at_least(version, [5, 7, 5]) {
        "WORK_COMPLETED AS work_completed, WORK_ESTIMATED AS work_estimated"
    } else {
        "NULL AS work_completed, NULL AS work_estimated"
    };
    format!(
        "SELECT THREAD_ID AS thread_id, EVENT_ID AS event_id, END_EVENT_ID AS end_event_id,
        NESTING_EVENT_ID AS nesting_event_id, NESTING_EVENT_TYPE AS nesting_event_type,
        EVENT_NAME AS event_name, TIMER_START AS timer_start_ps, TIMER_WAIT AS timer_wait_ps, {work}
        FROM performance_schema.events_stages_current WHERE THREAD_ID=? LIMIT 2"
    )
}

pub fn decode_stage(row: &impl NativeEvidenceRow, request: &MysqlCurrentRequestWork) -> Result<MysqlStageObservation> {
    if row.unsigned("end_event_id")?.is_some() {
        return Ok(MysqlStageObservation::NotObserved);
    }
    let thread_id = counter(row, "thread_id")?;
    let nesting_event_id = counter(row, "nesting_event_id")?;
    let nesting_event_type = row.native_text("nesting_event_type")?;
    if thread_id.as_ref() != Some(&request.thread_id)
        || nesting_event_id.as_ref() != Some(&request.statement_event_id)
        || nesting_event_type.as_deref() != Some("STATEMENT")
    {
        return Ok(MysqlStageObservation::Unlinked);
    }
    let event = MysqlStageEvent {
        thread_id: thread_id.ok_or_else(invalid)?,
        event_id: row.unsigned("event_id")?.ok_or_else(invalid)?.to_string(),
        nesting_event_id: nesting_event_id.ok_or_else(invalid)?,
        nesting_event_type: nesting_event_type.ok_or_else(invalid)?,
        event_name: row.native_text("event_name")?.filter(|name| !name.is_empty()).ok_or_else(invalid)?,
        timer_start_ps: counter(row, "timer_start_ps")?,
        timer_wait_ps: counter(row, "timer_wait_ps")?,
        work_completed: counter(row, "work_completed")?,
        work_estimated: counter(row, "work_estimated")?,
    };
    let stage = MysqlStageObservation::Observed { event: Box::new(event) };
    let candidate = MysqlCurrentRequestWork { stage: stage.clone(), ..request.clone() };
    if !candidate.is_valid() {
        return Err(invalid());
    }
    Ok(stage)
}

fn counter(row: &impl NativeEvidenceRow, field: &str) -> Result<Option<String>> {
    Ok(row.unsigned(field)?.map(|value| value.to_string()))
}

pub struct StatementActor<'a> {
    pub key: &'a ActivityKey,
    pub scope: ActivityScopeBasis,
    pub statement_identity: &'a NativeIdentity,
    pub database: &'a str,
}

pub fn decode_statement(
    row: &impl NativeEvidenceRow,
    actor: StatementActor<'_>,
    statement: DefinitionPayload,
) -> Result<MysqlCurrentRequestWorkObservation> {
    let request = actor.key.request.as_ref().ok_or_else(invalid)?;
    let observation = MysqlCurrentRequestWorkObservation {
        observed_at: canonical_time(
            &row.native_text("observed_at")?.filter(|value| !value.is_empty()).ok_or_else(invalid)?,
        )?,
        actor: actor.key.clone(),
        database: actor.database.into(),
        scope: actor.scope,
        statement_identity: actor.statement_identity.clone(),
        statement,
        work: Box::new(MysqlCurrentRequestWork {
            thread_id: actor.key.session.generation.clone(),
            statement_event_id: request.id.clone(),
            timer_start_ps: request.generation.clone(),
            timer_wait_ps: counter(row, "elapsed_ps")?,
            rows_examined: counter(row, "rows_examined")?,
            rows_sent: counter(row, "rows_sent")?,
            created_tmp_tables: counter(row, "created_tmp_tables")?,
            created_tmp_disk_tables: counter(row, "created_tmp_disk_tables")?,
            sort_merge_passes: counter(row, "sort_merge_passes")?,
            stage: MysqlStageObservation::Unavailable { reason: MysqlStageUnavailable::NotCollected },
        }),
    };
    if !observation.is_valid() {
        return Err(invalid());
    }
    Ok(observation)
}
