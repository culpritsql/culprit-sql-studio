use super::*;
use culprit_core::{EngineAccess, JobEntryRow, JobsReport, JobsSection, telemetry};
use culprit_model::Result;
use culprit_model::SourceId;

pub(super) fn explain(
    snapshot: &mut Snapshot,
    access: EngineAccess,
) -> (Option<Box<JobsReport>>, Option<Box<JobsSection<JobEntryRow>>>) {
    let startup_source = snapshot.jobs_fact().and_then(crate::views::jobs::primary_source);
    let framed = match startup_source {
        Some(source) => {
            let result = crate::views::jobs::explained_snapshot(snapshot, access)
                .and_then(|report| report.ok_or_else(|| culprit_core::Error::invalid(t!("view.jobs.invalid"))));
            admit_explanation(snapshot, source.into(), culprit_core::message!("view.jobs.invalid"), result)
        }
        None => None,
    };
    let section = section(snapshot, access, framed.clone()).ok().flatten().map(Box::new);
    (framed.map(|(report, _)| Box::new(report)), section)
}

fn section(
    snapshot: &Snapshot,
    access: EngineAccess,
    report: Option<(JobsReport, bool)>,
) -> Result<Option<JobsSection<JobEntryRow>>> {
    access.require_owner(&snapshot.server.engine)?;
    let owner = access.id();
    let (sources, title) = if owner == culprit_core::engine_ids::MSSQL {
        (&culprit_mssql::agent_jobs::SOURCES[..], culprit_core::message!("view.mssql_agent_jobs.title"))
    } else if owner == culprit_core::engine_ids::MYSQL {
        (&[telemetry::MYSQL_SCHEDULED_EVENTS_SOURCE][..], culprit_core::message!("view.mysql_events.title"))
    } else {
        return Ok(None);
    };
    let declared = sources.iter().map(|source| SourceId::parse(source)).collect::<Result<Vec<_>>>()?;
    crate::views::jobs::section_from_report(snapshot, &declared, title.into(), report)
}
