//! Public Jobs projection applies the admitted owner's publication policy to qualified rows.

use crate::{JobsReport, ResolvedSnapshot};
use culprit_check_kit::{
    Contributions,
    sections::{JOBS_SECTION_ID, JobsContent},
};
use culprit_model::{
    Engine, EngineRefusal, JobEntryRow, JobsSection, LocalizedText, Result, SectionProvenance, UtcInstant,
};

pub(crate) fn bind_contribution(
    source: ResolvedSnapshot<'_>,
    report: Option<&JobsReport>,
    contributions: &mut Contributions,
) -> Result<()> {
    let projected = project_snapshot(source, report)?;
    // The acquired native read or recorded outcome is the authority for row, namespace and clock qualification.
    if contributions.jobs.as_ref().is_some_and(|supplied| Some(supplied) != projected.as_ref()) {
        return Err(EngineRefusal::InvalidSource.into());
    }
    if contributions.sections.iter().any(|section| section.header.id == JOBS_SECTION_ID) {
        return Err(EngineRefusal::InvalidSource.into());
    }
    contributions.jobs = projected;
    Ok(())
}

/// A saved waits report can be supplied by a caller. Publish only the rows re-established
/// from its admitted original, through the same declaration as scan and retained analysis.
pub fn published_section(source: ResolvedSnapshot<'_>) -> Result<Option<JobsSection<JobEntryRow>>> {
    let Some(report) = super::explain_snapshot(
        source.wire(),
        culprit_model::engine_access::EngineAccess::admitted(source.engine()),
        source.roster(),
    )?
    else {
        return project_snapshot(source, None);
    };
    let mut section = retained_section(source.engine(), &report)?;
    section.header.provenance.scan_id = Some(source.wire().id.clone());
    Ok(Some(section))
}

pub(crate) fn project_snapshot(
    source: ResolvedSnapshot<'_>,
    report: Option<&JobsReport>,
) -> Result<Option<JobsSection<JobEntryRow>>> {
    let snapshot = source.wire();
    if let Some(declaration) = crate::native_spec(source.engine()).sections().jobs_declaration() {
        let origin = SectionProvenance {
            engine: source.engine().id(),
            scan_id: Some(snapshot.id.clone()),
            database: snapshot.identity.clone(),
            taken_at: UtcInstant::parse(&snapshot.taken_at)?,
        };
        let outcomes = report.map_or(snapshot.sources.as_slice(), |report| report.sources.as_slice());
        declaration.project(origin, outcomes, report.map(public_content))
    } else {
        Ok(None)
    }
}

/// A verified original supplies the native namespace and acquisition clock for publication.
pub fn retained_section(owner: Engine, report: &JobsReport) -> Result<JobsSection<JobEntryRow>> {
    let context = &report.context;
    let declaration = crate::native_spec(owner).sections().jobs_declaration().ok_or(EngineRefusal::InvalidSource)?;
    let origin = SectionProvenance {
        engine: context.target.engine(),
        scan_id: None,
        database: context.target.database().cloned(),
        taken_at: UtcInstant::parse(&context.observed_until)?,
    };
    declaration
        .project(origin, &report.sources, Some(public_content(report)))?
        .ok_or_else(|| EngineRefusal::InvalidSource.into())
}

fn public_content(report: &JobsReport) -> JobsContent<JobEntryRow> {
    JobsContent {
        title: LocalizedText::new(report.title.message()),
        observed_rows: report.observed_rows,
        limitations: report.limitations.iter().map(|line| LocalizedText::new(line.message())).collect(),
        rows: report.entries.iter().map(|entry| entry.row.clone()).collect(),
    }
}
