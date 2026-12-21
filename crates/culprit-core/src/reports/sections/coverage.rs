//! Section bindings that require the installed owner roster or host report types.
use culprit_check_kit::sections::DetailSection;
use culprit_model::EngineRefusal;
use culprit_model::{Result, SectionHeader};

pub(super) fn source_acquisitions(
    _: &[crate::HistoricalSourceOverhead],
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    Ok(section.finish(culprit_model::message!("view.source_overhead.title").into()))
}

pub(super) fn provider_acquisition(
    _: &crate::ProviderAcquisitionReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    Ok(section.finish(culprit_model::message!("view.provider_acquisition.title").into()))
}

pub(super) fn native_failures(
    item: &crate::retained_failure_report::RetainedFailureReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.report(culprit_checks::views::retained_failures::REPORT_TITLE, &item.title, |sources| {
        sources.record(crate::source_id::NATIVE_FAILURES, item.source_state, item.source_reason.as_ref())
    })
}

pub(super) fn job_history(item: &crate::JobsReport, section: DetailSection<'_>) -> Result<SectionHeader> {
    let sections = crate::engines::native_spec_for_id(&item.context.target.engine()).sections();
    let declaration = sections.jobs_declaration().ok_or(EngineRefusal::InvalidSource)?;
    let title = declaration
        .checked_title(
            &item.title,
            section.saved_title(),
            |source| item.sources.iter().find(|row| row.source.as_str() == source).map(|row| row.state),
            item.entries.iter().map(|entry| &entry.row.source),
            item.entries_limited,
        )
        .ok_or(EngineRefusal::InvalidSource)?;
    section.measured(item.observed_rows).titled(title.clone(), |sources| sources.outcomes(&item.sources))
}
