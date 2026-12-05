//! Public Jobs projection. Original clock qualification and native reports stay at the retained reader.

use std::collections::BTreeMap;

use crate::{
    EngineAccess, JobExecution, JobExecutionPlacement, JobExecutionStatus, JobExecutionTime, JobsReport,
    SnapshotDraft as Snapshot,
};
use culprit_check_kit::sections::{SectionDecl, jobs};
use culprit_model::Result;
use culprit_model::{
    JobEntryRow, JobState, JobsSection, LocalizedText, SectionEntry, SectionProvenance, SourceId, UtcInstant,
};

const PUBLIC_FIELDS: &[&str] = &[
    "view.mssql_agent_jobs.field.enabled",
    "view.mssql_agent_jobs.field.observed_at",
    "view.mssql_agent_jobs.field.outcome",
    "view.mssql_agent_jobs.field.duration",
    "view.mssql_agent_jobs.field.retries",
    "view.mysql_events.field.type",
    "view.mysql_events.field.observed_at",
    "view.mysql_events.field.interval_value",
    "view.mysql_events.field.interval_field",
    "view.jobs.metric.observed_at",
    "view.jobs.metric.scheduled",
    "view.jobs.metric.total_runs",
    "view.jobs.metric.total_successes",
    "view.jobs.metric.total_failures",
    "view.jobs.metric.succeeded",
];

/// Project the bounded scheduler report with the owner's declared public coverage.
pub fn section_snapshot(
    snapshot: &Snapshot,
    engine: EngineAccess,
    declared_sources: &[SourceId],
    title: LocalizedText,
) -> Result<Option<JobsSection<JobEntryRow>>> {
    engine.require_owner(&snapshot.server.engine)?;
    let report = super::explained_snapshot(snapshot, engine)?;
    section_from_report(snapshot, declared_sources, title, report)
}

pub(crate) fn section_from_report(
    snapshot: &Snapshot,
    declared_sources: &[SourceId],
    title: LocalizedText,
    report: Option<(JobsReport, bool)>,
) -> Result<Option<JobsSection<JobEntryRow>>> {
    let origin = SectionProvenance {
        engine: snapshot.server.engine.clone(),
        scan_id: Some(snapshot.id.clone()),
        database: snapshot.identity.clone(),
        taken_at: UtcInstant::parse(snapshot.taken_at.as_str())?,
    };
    let declaration = SectionDecl { id: "jobs", sources: declared_sources, public_fields: PUBLIC_FIELDS };
    match report {
        Some((report, namespace_qualified)) => section(declaration, origin, report, namespace_qualified).map(Some),
        None => Ok(coverage_only(declaration, origin, title, &snapshot.sources)),
    }
}

fn coverage_only(
    declaration: SectionDecl<'_>,
    origin: SectionProvenance,
    title: LocalizedText,
    outcomes: &[culprit_model::SourceOutcome],
) -> Option<JobsSection<JobEntryRow>> {
    use culprit_model::{SectionStatus, SourceState};
    // A denied or empty read is recorded even if there is no native body. Collected rows cannot
    // be reconstructed from their coverage alone.
    let known: Vec<_> = outcomes
        .iter()
        .filter(|outcome| {
            matches!(outcome.state, SourceState::Empty | SourceState::Unavailable | SourceState::NotApplicable)
        })
        .cloned()
        .collect();
    let input = declaration.header_from_outcomes(title, origin, &known, None, vec![]);
    let section = jobs(input, vec![]);
    (section.header.status != SectionStatus::Unknown).then_some(section)
}

fn section(
    declaration: SectionDecl<'_>,
    origin: SectionProvenance,
    report: JobsReport,
    namespace_qualified: bool,
) -> Result<JobsSection<JobEntryRow>> {
    let header = declaration.header_from_outcomes(
        LocalizedText::raw(report.title),
        origin,
        &report.sources,
        Some(report.observed_rows),
        report.limitations.into_iter().map(LocalizedText::raw).collect(),
    );
    let by_observation = execution_index(&report.executions.entries);
    let rows = report
        .entries
        .into_iter()
        .map(|entry| {
            let exact = by_observation.get(&(entry.source.as_str(), entry.observation_key.as_str())).copied().flatten();
            let (state, occurred_at) = exact.map_or(Ok((None, None)), placement)?;
            Ok(JobEntryRow {
                source: SourceId::parse(&entry.source)?,
                job_id: entry.job_id,
                observation_key: entry.observation_key,
                state,
                occurred_at: occurred_at.filter(|_| namespace_qualified),
                entry: SectionEntry {
                    title: LocalizedText::raw(entry.title),
                    explanation: LocalizedText::raw(entry.explanation),
                    investigation: vec![LocalizedText::raw(entry.investigation)],
                    verification: vec![LocalizedText::raw(entry.verify)],
                    values: vec![],
                },
                metrics: entry.metrics,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(jobs(header, rows))
}

fn execution_index(entries: &[JobExecution]) -> BTreeMap<(&str, &str), Option<&JobExecution>> {
    let mut exact = BTreeMap::new();
    for entry in entries {
        let key = (entry.reference.source.as_str(), entry.reference.observation_key.as_str());
        exact.entry(key).and_modify(|previous| *previous = None).or_insert(Some(entry));
    }
    exact
}

fn placement(execution: &JobExecution) -> Result<(Option<JobState>, Option<UtcInstant>)> {
    if execution.placement == JobExecutionPlacement::AmbiguousNativeIdentity {
        return Ok((None, None));
    }
    let occurred = match (&execution.placement, &execution.time) {
        (JobExecutionPlacement::Utc, JobExecutionTime::Utc { started_at, .. }) => Some(UtcInstant::parse(started_at)?),
        _ => None,
    };
    let state = match execution.status {
        JobExecutionStatus::Failed => Some(JobState::Failed),
        JobExecutionStatus::Succeeded => Some(JobState::Succeeded),
        JobExecutionStatus::Cancelled => Some(JobState::Cancelled),
        JobExecutionStatus::InProgress => Some(JobState::Running),
        JobExecutionStatus::Retry | JobExecutionStatus::Unknown => None,
    };
    Ok((state, occurred))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{EngineId, SectionStatus, SourceOutcome, SourceState};

    #[test]
    fn coverage_keeps_missing_empty_and_unavailable_distinct() {
        let source = SourceId::parse("orders jobs").unwrap();
        let declaration =
            || SectionDecl { id: "jobs", sources: std::slice::from_ref(&source), public_fields: PUBLIC_FIELDS };
        let origin = || SectionProvenance {
            engine: EngineId::from_static("test-engine"),
            scan_id: Some("orders".into()),
            database: None,
            taken_at: UtcInstant::parse("2025-01-01T00:00:00Z").unwrap(),
        };
        let build = |outcomes: &[SourceOutcome]| {
            coverage_only(declaration(), origin(), LocalizedText::raw(""), outcomes).map(|section| section.header)
        };
        assert!(build(&[]).is_none());
        let present = SourceOutcome { source: source.clone(), state: SourceState::Collected, reason: None };
        assert!(build(&[present]).is_none());
        let empty =
            build(&[SourceOutcome { source: source.clone(), state: SourceState::Empty, reason: None }]).unwrap();
        assert_eq!((empty.status, empty.observed_rows), (SectionStatus::Empty, Some(0)));
        let denied = build(&[SourceOutcome {
            source: source.clone(),
            state: SourceState::Unavailable,
            reason: Some(LocalizedText::raw("")),
        }])
        .unwrap();
        assert_eq!((denied.status, denied.observed_rows), (SectionStatus::Unavailable, None));
        assert_eq!(denied.unavailable_reasons.len(), 1);
    }
}
