//! MySQL replication originals and current memory observations have different custody.
use culprit_check_kit::sections::DetailSection;
use culprit_model::{Result, SectionHeader};

pub fn group_replication(
    items: &[crate::replication_reports::group_replication::GroupReplicationReport],
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.group(
        crate::replication_reports::group_replication::REPORT_TITLE,
        items,
        |item| &item.title,
        |sources, item| sources.outcomes(&item.sources),
    )
}

pub fn galera(
    items: &[crate::replication_reports::galera::GaleraReport],
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.group(
        crate::replication_reports::galera::REPORT_TITLE,
        items,
        |item| &item.title,
        |sources, item| sources.outcomes(&item.sources),
    )
}

pub fn session_memory(
    item: &culprit_model::reports::memory_participants::MemoryParticipantsReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.current(&crate::ID)?.report(crate::session_memory::REPORT_TITLE, &item.title, |sources| {
        sources.record(crate::reads::sources::SESSION_MEMORY.name, item.source_state, item.source_reason.as_ref())
    })
}

pub fn runtime_distributions(
    item: &culprit_mysql_portable::reports::RuntimeDistributionReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.report(crate::runtime_distribution_report::REPORT_TITLE, &item.title, |sources| {
        sources.outcomes(&item.sources)
    })
}
