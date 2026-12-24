//! Interpret SQL Server Agent metadata, job, step, history and context rows without assigning a SQL owner.
use culprit_model::{
    Error, JobExecutionStatus, Metric, ObservationBounds, Result, SectionEntry,
    i18n::{Message, MessageValue, ReportText},
    key, locate_error, message, t,
    time::canonical_time,
};

use super::{
    MssqlAgentAvailability, MssqlAgentContext, MssqlAgentContextBound, MssqlAgentHistory, MssqlAgentJob,
    MssqlAgentJobsMetadata, MssqlAgentMetadataRecheck, MssqlAgentObject, MssqlAgentStep, MssqlAgentVisibility,
};

pub use super::AgentRowRef;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentEntryKind {
    State,
    RetainedRun,
    RetainedStep,
    AgentContext,
}

pub struct AgentEntryPresentation {
    pub kind: AgentEntryKind,
    pub job_id: Option<String>,
    pub section: SectionEntry,
    pub metrics: Vec<Metric>,
}

pub struct AgentReportPresentation {
    pub title: ReportText,
    pub summary: ReportText,
    pub limitations: Vec<ReportText>,
}

pub struct AgentSnapshotPresentation<Entry, Source> {
    pub presentation: AgentReportPresentation,
    pub entries: Vec<Entry>,
    pub sources: Vec<Source>,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub entries_limited: bool,
}

pub fn present_snapshot<'a, Row: 'a, Entry, Source>(
    metadata: &MssqlAgentJobsMetadata,
    sources: &'a [culprit_model::StateSourceCoverage],
    observations: &'a [Row],
    (read_complete, limit): (bool, usize),
    row_fields: impl Fn(&'a Row) -> (&'a str, &'a str, Option<AgentRowRef<'a>>),
    build_entry: impl Fn(&'a Row, AgentEntryPresentation) -> Result<Entry>,
    build_source: impl Fn(&'a culprit_model::StateSourceCoverage, usize, bool) -> Result<Source>,
) -> Result<AgentSnapshotPresentation<Entry, Source>> {
    let mut rows = observations.iter().collect::<Vec<_>>();
    rows.sort_by(|left, right| {
        let (left_source, left_key, left_agent) = row_fields(left);
        let (right_source, right_key, right_agent) = row_fields(right);
        (priority(left_agent), left_source, left_key).cmp(&(priority(right_agent), right_source, right_key))
    });
    let entries = rows
        .iter()
        .take(limit)
        .map(|row| {
            let (_, _, agent_row) = row_fields(row);
            let presented = present_entry(agent_row.ok_or_else(|| locate_error!(invalid()))?);
            build_entry(row, presented)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut counts = std::collections::BTreeMap::<&str, usize>::new();
    for row in observations {
        let (source, _, _) = row_fields(row);
        *counts.entry(source).or_default() += 1;
    }
    let presented_sources = sources
        .iter()
        .map(|source| build_source(source, counts.get(source.source.as_str()).copied().unwrap_or(0), read_complete))
        .collect::<Result<Vec<_>>>()?;
    let entries_limited = rows.len() > limit;
    let presentation = present_report(metadata, observations.len(), read_complete, entries_limited);
    Ok(AgentSnapshotPresentation {
        presentation,
        entries,
        sources: presented_sources,
        native_rows: sources.iter().map(|source| source.records).sum(),
        observed_rows: observations.len() as u32,
        entries_limited,
    })
}

pub struct QualifiedAgentWindow {
    pub agent_session_id: String,
    pub observed_from: String,
    pub observed_until: String,
}

pub struct ActiveJobWindow {
    pub started_without_offset: String,
    pub observed_at: String,
    pub observed_from: Option<String>,
    pub observed_until: Option<String>,
    pub qualified: bool,
}

pub fn invalid() -> Error {
    Error::invalid(t!("view.jobs.invalid"))
}

pub fn priority(row: Option<AgentRowRef<'_>>) -> u8 {
    match row {
        Some(AgentRowRef::History(point)) if point.execution_status() == JobExecutionStatus::Failed => 0,
        Some(AgentRowRef::History(_)) => 1,
        Some(AgentRowRef::Job(_)) => 2,
        Some(AgentRowRef::Step(_)) => 3,
        _ => 4,
    }
}

pub fn present_report(
    metadata: &MssqlAgentJobsMetadata,
    observed_rows: usize,
    read_complete: bool,
    entries_limited: bool,
) -> AgentReportPresentation {
    let mut limitations = if metadata.availability == MssqlAgentAvailability::NotApplicable {
        Vec::new()
    } else {
        vec![
            message!("view.mssql_agent_jobs.limit.scope"),
            message!("view.mssql_agent_jobs.limit.history"),
            message!("view.mssql_agent_jobs.limit.local_clock"),
            message!("view.mssql_agent_jobs.limit.definition"),
            message!("view.mssql_agent_jobs.limit.owner"),
        ]
    };
    if metadata.availability != MssqlAgentAvailability::NotApplicable
        && metadata.visibility != MssqlAgentVisibility::Sysadmin
    {
        limitations.push(message!("view.mssql_agent_jobs.limit.visibility"));
    }
    if metadata.recheck != MssqlAgentMetadataRecheck::Unchanged
        && metadata.availability != MssqlAgentAvailability::NotApplicable
    {
        limitations.push(message!("view.mssql_agent_jobs.limit.recheck"));
    }
    if !read_complete {
        limitations.push(message!("view.jobs.limit.read"));
    }
    if entries_limited {
        limitations.push(message!("view.jobs.limit.presentation"));
    }
    let summary = if metadata.availability == MssqlAgentAvailability::NotApplicable {
        message!("view.mssql_agent_jobs.summary.not_applicable")
    } else if observed_rows == 0 {
        message!("view.mssql_agent_jobs.summary.unavailable")
    } else {
        message!("view.mssql_agent_jobs.summary.rows", count = MessageValue::Digits(observed_rows.to_string()))
    };
    AgentReportPresentation {
        title: super::JOBS_SECTION.title().display(),
        summary: summary.into(),
        limitations: limitations.into_iter().map(ReportText::from).collect(),
    }
}

pub fn present_entry(row: AgentRowRef<'_>) -> AgentEntryPresentation {
    let (job_id, kind, title, explanation, metrics) = match row {
        AgentRowRef::Job(point) => (
            Some(point.job_id.clone()),
            AgentEntryKind::State,
            message!("view.mssql_agent_jobs.job.title"),
            job_explanation(point),
            job_metrics(point),
        ),
        AgentRowRef::Step(point) => (
            Some(point.job_id.clone()),
            AgentEntryKind::State,
            message!("view.mssql_agent_jobs.step.title"),
            message!("view.mssql_agent_jobs.step.explanation"),
            step_metrics(point),
        ),
        AgentRowRef::History(point) => (
            Some(point.job_id.clone()),
            if point.step_id == "0" { AgentEntryKind::RetainedRun } else { AgentEntryKind::RetainedStep },
            message!("view.mssql_agent_jobs.history.title"),
            point.history_explanation(),
            history_metrics(point),
        ),
        AgentRowRef::Context(point) => (
            None,
            AgentEntryKind::AgentContext,
            message!("view.mssql_agent_jobs.context.title"),
            message!("view.mssql_agent_jobs.context.explanation"),
            context_metrics(point),
        ),
    };
    AgentEntryPresentation {
        kind,
        job_id,
        section: SectionEntry {
            title: title.into(),
            explanation: explanation.into(),
            investigation: vec![message!("view.mssql_agent_jobs.investigate").into()],
            verification: vec![message!("view.mssql_agent_jobs.verify").into()],
            values: Vec::new(),
        },
        metrics,
    }
}

/// Active SQL Server Agent job rows remain in `sysjobactivity` with `stop_execution_date IS NULL` even if Agent stops
/// or restarts. Only a complete, unchanged read bracketed by the same running Agent session and running Agent service
/// rows qualifies the UTC observation window `[observed_from, observed_until]`.
pub fn qualified_active_bounds<'a>(
    metadata: &MssqlAgentJobsMetadata,
    contexts: impl IntoIterator<Item = &'a MssqlAgentContext>,
    read_complete: bool,
) -> Option<QualifiedAgentWindow> {
    if !read_complete
        || metadata.availability != MssqlAgentAvailability::Supported
        || metadata.recheck != MssqlAgentMetadataRecheck::Unchanged
        || ![MssqlAgentObject::Jobs, MssqlAgentObject::Activity, MssqlAgentObject::Sessions, MssqlAgentObject::Services]
            .into_iter()
            .all(|object| metadata.available(object))
    {
        return None;
    }
    let mut before = None;
    let mut after = None;
    for context in contexts {
        match context.bound {
            MssqlAgentContextBound::Before if before.is_none() => before = Some(context),
            MssqlAgentContextBound::After if after.is_none() => after = Some(context),
            _ => {}
        }
    }
    let (before, after) = (before?, after?);
    let session = before.session.as_ref().filter(|session| after.session.as_ref() == Some(*session))?;
    if before.services_limited
        || after.services_limited
        || before.services.is_empty()
        || before.services != after.services
        || !before.services.iter().all(|service| service.status == Some(4))
    {
        return None;
    }
    let observed_from = canonical_time(before.observed_at.as_str()).ok()?;
    let observed_until = canonical_time(after.observed_at.as_str()).ok()?;
    ObservationBounds::new(&observed_from, &observed_until)?;
    Some(QualifiedAgentWindow { agent_session_id: session.session_id.clone(), observed_from, observed_until })
}

pub fn qualify_active_job(
    point: &MssqlAgentJob,
    qualified_window: Option<&QualifiedAgentWindow>,
) -> Result<Option<ActiveJobWindow>> {
    let Some(activity) = point.activity.as_ref() else {
        return Ok(None);
    };
    let Some(started_without_offset) =
        activity.started_without_offset.as_ref().filter(|_| activity.stopped_without_offset.is_none())
    else {
        return Ok(None);
    };
    let observed_at = canonical_time(point.observed_at.as_str()).map_err(|_| locate_error!(invalid()))?;
    let qualified = qualified_window.filter(|window| {
        window.agent_session_id == activity.agent_session_id
            && ObservationBounds::new(&window.observed_from, &observed_at).is_some()
            && ObservationBounds::new(&observed_at, &window.observed_until).is_some()
    });
    Ok(Some(ActiveJobWindow {
        started_without_offset: started_without_offset.clone(),
        observed_at,
        observed_from: qualified.map(|window| window.observed_from.clone()),
        observed_until: qualified.map(|window| window.observed_until.clone()),
        qualified: qualified.is_some(),
    }))
}

fn job_explanation(point: &MssqlAgentJob) -> Message {
    let activity = match &point.activity {
        None => message!("view.mssql_agent_jobs.job.no_activity"),
        Some(activity) => match (&activity.started_without_offset, &activity.stopped_without_offset) {
            (Some(_), None) => message!("view.mssql_agent_jobs.job.unfinished"),
            (_, Some(_)) => message!("view.mssql_agent_jobs.job.stopped"),
            _ => message!("view.mssql_agent_jobs.job.unreported"),
        },
    };
    Message::append_paragraph(message!("view.mssql_agent_jobs.job.definition"), activity)
}

fn job_metrics(point: &MssqlAgentJob) -> Vec<Metric> {
    let mut values = vec![
        metric(key!("view.mssql_agent_jobs.field.name"), &point.name),
        metric(key!("view.mssql_agent_jobs.field.observed_at"), point.observed_at.as_str()),
        metric(key!("view.mssql_agent_jobs.field.job_id"), &point.job_id),
        metric(key!("view.mssql_agent_jobs.field.enabled"), if point.enabled { "1" } else { "0" }),
        metric(key!("view.mssql_agent_jobs.field.version"), &point.version_number),
        metric(key!("view.mssql_agent_jobs.field.start_step"), &point.start_step_id),
    ];
    optional(&mut values, key!("view.mssql_agent_jobs.field.created"), point.created_without_offset.as_deref());
    optional(&mut values, key!("view.mssql_agent_jobs.field.modified"), point.modified_without_offset.as_deref());
    if let Some(activity) = &point.activity {
        values.push(metric(key!("view.mssql_agent_jobs.field.agent_session"), &activity.agent_session_id));
        for (name, value) in [
            (key!("view.mssql_agent_jobs.field.requested"), activity.requested_without_offset.as_deref()),
            (key!("view.mssql_agent_jobs.field.request_source"), activity.request_source.as_deref()),
            (key!("view.mssql_agent_jobs.field.queued"), activity.queued_without_offset.as_deref()),
            (key!("view.mssql_agent_jobs.field.started"), activity.started_without_offset.as_deref()),
            (key!("view.mssql_agent_jobs.field.stopped"), activity.stopped_without_offset.as_deref()),
            (key!("view.mssql_agent_jobs.field.last_step"), activity.last_executed_step_id.as_deref()),
            (key!("view.mssql_agent_jobs.field.last_step_time"), activity.last_executed_step_without_offset.as_deref()),
            (key!("view.mssql_agent_jobs.field.next_scheduled"), activity.next_scheduled_without_offset.as_deref()),
        ] {
            optional(&mut values, name, value);
        }
    }
    values
}

fn step_metrics(point: &MssqlAgentStep) -> Vec<Metric> {
    let mut values = vec![
        metric(key!("view.mssql_agent_jobs.field.name"), &point.name),
        metric(key!("view.mssql_agent_jobs.field.observed_at"), point.observed_at.as_str()),
        metric(key!("view.mssql_agent_jobs.field.job_id"), &point.job_id),
        metric(key!("view.mssql_agent_jobs.field.step_id"), &point.step_id),
        metric(key!("view.mssql_agent_jobs.field.subsystem"), &point.subsystem),
    ];
    optional(&mut values, key!("view.mssql_agent_jobs.field.database"), point.database_name.as_deref());
    values
}

fn history_metrics(point: &MssqlAgentHistory) -> Vec<Metric> {
    let mut values = vec![
        metric(key!("view.mssql_agent_jobs.field.observed_at"), point.observed_at.as_str()),
        metric(key!("view.mssql_agent_jobs.field.job_id"), &point.job_id),
        metric(key!("view.mssql_agent_jobs.field.history_id"), &point.instance_id),
        metric(key!("view.mssql_agent_jobs.field.step_id"), &point.step_id),
        metric(key!("view.mssql_agent_jobs.field.outcome"), &point.run_status.to_string()),
        metric(key!("view.mssql_agent_jobs.field.run_date"), &point.run_date),
        metric(key!("view.mssql_agent_jobs.field.run_time"), &point.run_time),
        metric(key!("view.mssql_agent_jobs.field.duration"), &point.run_duration),
        metric(key!("view.mssql_agent_jobs.field.sql_message"), &point.sql_message_id),
        metric(key!("view.mssql_agent_jobs.field.sql_severity"), &point.sql_severity),
        metric(key!("view.mssql_agent_jobs.field.retries"), &point.retries_attempted),
    ];
    optional(&mut values, key!("view.mssql_agent_jobs.field.stored_step"), point.stored_step_name.as_deref());
    optional(&mut values, key!("view.mssql_agent_jobs.field.reported_server"), point.reported_server.as_deref());
    values
}

fn context_metrics(point: &MssqlAgentContext) -> Vec<Metric> {
    let mut values = vec![
        metric(key!("view.mssql_agent_jobs.field.observed_at"), point.observed_at.as_str()),
        metric(
            key!("view.mssql_agent_jobs.field.bound"),
            &match point.bound {
                MssqlAgentContextBound::Before => t!("view.mssql_agent_jobs.before"),
                MssqlAgentContextBound::After => t!("view.mssql_agent_jobs.after"),
            },
        ),
    ];
    if let Some(session) = &point.session {
        values.push(metric(key!("view.mssql_agent_jobs.field.agent_session"), &session.session_id));
        optional(
            &mut values,
            key!("view.mssql_agent_jobs.field.agent_start"),
            session.started_without_offset.as_deref(),
        );
    }
    for service in &point.services {
        values.push(metric(key!("view.mssql_agent_jobs.field.service_name"), &service.name));
        values.push(metric(
            key!("view.mssql_agent_jobs.field.service_status"),
            &service.status.map(|value| value.to_string()).unwrap_or_else(|| t!("view.mssql_agent_jobs.unknown")),
        ));
        optional(
            &mut values,
            key!("view.mssql_agent_jobs.field.service_start"),
            service.started_with_offset.as_deref(),
        );
    }
    if point.services_limited {
        values.push(metric(key!("view.mssql_agent_jobs.field.service_limit"), &t!("view.mssql_agent_jobs.limited")));
    }
    values
}

fn metric(name: &str, value: &str) -> Metric {
    Metric::said_text(name, value)
}

fn optional(values: &mut Vec<Metric>, name: &str, value: Option<&str>) {
    if let Some(value) = value {
        values.push(metric(name, value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_jobs::{
        MssqlAgentAccess, MssqlAgentCapability, MssqlAgentJobActivity, MssqlAgentService, MssqlAgentSession,
    };
    use culprit_model::UtcInstant;

    fn metadata(availability: MssqlAgentAvailability) -> MssqlAgentJobsMetadata {
        let capability = |object| MssqlAgentCapability {
            object,
            access: if availability == MssqlAgentAvailability::Supported {
                MssqlAgentAccess::Available
            } else {
                MssqlAgentAccess::NotApplicable
            },
            columns_sha256: None,
            object_id: None,
        };
        MssqlAgentJobsMetadata {
            engine_edition: 3,
            major_version: 16,
            availability,
            visibility: MssqlAgentVisibility::Sysadmin,
            capabilities: vec![
                capability(MssqlAgentObject::Jobs),
                capability(MssqlAgentObject::Steps),
                capability(MssqlAgentObject::Activity),
                capability(MssqlAgentObject::History),
                capability(MssqlAgentObject::Sessions),
                capability(MssqlAgentObject::Services),
            ],
            history_limit: 100,
            recheck: MssqlAgentMetadataRecheck::Unchanged,
        }
    }

    fn context(bound: MssqlAgentContextBound, at: &str, status: Option<i32>) -> MssqlAgentContext {
        MssqlAgentContext {
            observed_at: UtcInstant::parse(at).unwrap(),
            bound,
            session: Some(MssqlAgentSession {
                session_id: "7".into(),
                started_without_offset: Some("2026-01-01T00:00:00".into()),
            }),
            services: vec![MssqlAgentService {
                name: "SQLSERVERAGENT".into(),
                status,
                started_with_offset: Some("2026-01-01T00:00:00+00:00".into()),
            }],
            services_limited: false,
        }
    }

    #[test]
    fn active_job_window_requires_running_bracketed_session_and_matching_bounds() {
        let meta = metadata(MssqlAgentAvailability::Supported);
        let before = context(MssqlAgentContextBound::Before, "2026-01-01T10:00:00Z", Some(4));
        let after = context(MssqlAgentContextBound::After, "2026-01-01T10:00:02Z", Some(4));
        let window = qualified_active_bounds(&meta, [&before, &after], true).expect("qualified window");
        assert_eq!(window.agent_session_id, "7");
        let stopped_service = context(MssqlAgentContextBound::Before, "2026-01-01T10:00:00Z", Some(1));
        assert!(qualified_active_bounds(&meta, [&stopped_service, &after], true).is_none());
        let job = MssqlAgentJob {
            observed_at: UtcInstant::parse("2026-01-01T10:00:01Z").unwrap(),
            job_id: "00000000-0000-0000-0000-000000000001".into(),
            name: "nightly".into(),
            enabled: true,
            version_number: "1".into(),
            start_step_id: "1".into(),
            created_without_offset: None,
            modified_without_offset: None,
            activity: Some(MssqlAgentJobActivity {
                agent_session_id: "7".into(),
                requested_without_offset: None,
                request_source: None,
                queued_without_offset: None,
                started_without_offset: Some("2026-01-01T09:59:00".into()),
                stopped_without_offset: None,
                last_executed_step_id: None,
                last_executed_step_without_offset: None,
                next_scheduled_without_offset: None,
            }),
        };
        let active = qualify_active_job(&job, Some(&window)).unwrap().expect("active job");
        assert!(active.qualified);
        assert_eq!(active.observed_from.as_deref(), Some(window.observed_from.as_str()));
        let entry = present_entry(AgentRowRef::Job(&job));
        assert_eq!(entry.kind, AgentEntryKind::State);
        assert!(entry.section.explanation.text().contains(&t!("view.mssql_agent_jobs.job.unfinished")));
        assert_eq!(
            entry.section.explanation.source(),
            Some(&Message::paragraph(vec![
                message!("view.mssql_agent_jobs.job.definition"),
                message!("view.mssql_agent_jobs.job.unfinished"),
            ]))
        );
    }

    #[test]
    fn not_applicable_report_withholds_agent_limitations_and_notes_incomplete_read() {
        let report = present_report(&metadata(MssqlAgentAvailability::NotApplicable), 0, false, false);
        assert_eq!(report.summary, t!("view.mssql_agent_jobs.summary.not_applicable"));
        assert_eq!(report.limitations, vec![t!("view.jobs.limit.read")]);
    }

    #[test]
    fn a_service_that_changed_or_is_missing_during_the_read_leaves_the_window_open() {
        let meta = metadata(MssqlAgentAvailability::Supported);
        let before = context(MssqlAgentContextBound::Before, "2026-01-01T10:00:00Z", Some(4));
        let after = context(MssqlAgentContextBound::After, "2026-01-01T10:00:02Z", Some(4));
        assert!(qualified_active_bounds(&meta, [&before, &after], true).is_some());

        let mut restarted = after.clone();
        restarted.services[0].started_with_offset = Some("2026-01-01T10:00:01+00:00".into());
        let mut cut = after.clone();
        cut.services_limited = true;
        for after in [&restarted, &cut] {
            assert!(qualified_active_bounds(&meta, [&before, after], true).is_none());
        }
        let without = |context: &MssqlAgentContext| MssqlAgentContext { services: vec![], ..context.clone() };
        assert!(qualified_active_bounds(&meta, [&without(&before), &without(&after)], true).is_none());
    }
}
