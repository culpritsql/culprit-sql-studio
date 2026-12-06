//! One ordered selection of the native sections that the report preparer produced.

use super::*;
use crate::presentation::query_history::{self, Fragment};
use culprit_core::reports::mssql::{CdcReport, ChangeFeedReport, TableMemoryReport};
use culprit_core::{
    GaleraReport, GroupReplicationReport, HistoricalSourceOverhead, IndexConfigurationReport, IndexedViewsReport,
    InstanceResourceReport, ManagedInstanceResourceReport, OperationalReports, PerformanceCounterReport,
    PoolSettingsReport, ProviderAcquisitionReport,
};
use culprit_model::presentation::section::markdown_text_block;

pub(crate) enum PreparedSection<'a> {
    ManagedInstance(&'a ManagedInstanceResourceReport),
    Pool(&'a PoolSettingsReport),
    Numa(&'a [InstanceResourceReport]),
    Cdc(&'a [CdcReport]),
    ChangeFeed(&'a [ChangeFeedReport]),
    GroupReplication(&'a [GroupReplicationReport]),
    Galera(&'a [GaleraReport]),
    QueryHistory(Fragment<'a>),
    TableMemory(&'a [TableMemoryReport]),
    ProviderAcquisition(&'a ProviderAcquisitionReport),
    HistoricalAcquisition(&'a [HistoricalSourceOverhead]),
    IndexedViews(&'a [IndexedViewsReport]),
    IndexConfiguration(&'a [IndexConfigurationReport]),
    PerformanceCounters(&'a [PerformanceCounterReport]),
}

pub(crate) fn prepared_sections(report: &OperationalReports) -> impl Iterator<Item = PreparedSection<'_>> {
    [
        report.managed_instance_resources.as_deref().map(PreparedSection::ManagedInstance),
        report.pool_settings.as_deref().map(PreparedSection::Pool),
        report.numa_nodes.as_deref().map(PreparedSection::Numa),
        report.change_capture.cdc.as_deref().map(PreparedSection::Cdc),
        report.change_capture.change_feed.as_deref().map(PreparedSection::ChangeFeed),
        report.group_replication.as_deref().map(PreparedSection::GroupReplication),
        report.galera.as_deref().map(PreparedSection::Galera),
    ]
    .into_iter()
    .flatten()
    .chain(query_history::prepared(report).map(PreparedSection::QueryHistory))
    .chain(
        [
            report.table_memory.as_deref().map(PreparedSection::TableMemory),
            report.provider_acquisition.as_deref().map(PreparedSection::ProviderAcquisition),
            (!report.source_acquisitions.is_empty())
                .then_some(PreparedSection::HistoricalAcquisition(&report.source_acquisitions)),
            (!report.indexed_views.is_empty()).then_some(PreparedSection::IndexedViews(&report.indexed_views)),
            (!report.index_configuration.is_empty())
                .then_some(PreparedSection::IndexConfiguration(&report.index_configuration)),
            (!report.performance_counters.is_empty())
                .then_some(PreparedSection::PerformanceCounters(&report.performance_counters)),
        ]
        .into_iter()
        .flatten(),
    )
}

/// Use only the prepared section views, never the originals or receipt documents.
pub fn scan_text(report: &OperationalReports, full: bool) -> Vec<String> {
    let mut sections = Vec::new();
    for section in prepared_sections(report) {
        match section {
            PreparedSection::ManagedInstance(view) => sections.push(managed_instance_resources(view)),
            PreparedSection::Pool(view) => sections.push(pool_settings(view)),
            PreparedSection::Numa(views) => sections.extend(views.iter().map(instance_resources)),
            PreparedSection::Cdc(views) => sections.extend(views.iter().map(cdc)),
            PreparedSection::ChangeFeed(views) => sections.extend(views.iter().map(change_feed)),
            PreparedSection::GroupReplication(views) => {
                sections.extend(views.iter().map(|report| member_replication(report.public_view())))
            }
            PreparedSection::Galera(views) => {
                sections.extend(views.iter().map(|report| member_replication(report.public_view())))
            }
            PreparedSection::QueryHistory(fragment) => sections.push(query_history_fragment(fragment)),
            PreparedSection::TableMemory(views) => sections.extend(views.iter().map(table_memory)),
            PreparedSection::ProviderAcquisition(view) if full => sections.push(provider_acquisition(view)),
            PreparedSection::ProviderAcquisition(view) => sections.push(provider_acquisition_brief(view)),
            PreparedSection::HistoricalAcquisition(views) => sections.push(historical_source_overhead(views)),
            PreparedSection::IndexedViews(views) => sections.extend(views.iter().map(indexed_views)),
            PreparedSection::IndexConfiguration(views) => sections.extend(views.iter().map(index_configuration)),
            PreparedSection::PerformanceCounters(views) => sections.push(performance_counter_populations(views)),
        }
    }
    sections
}

pub fn scan_markdown(report: &OperationalReports) -> String {
    scan_text(report, true).iter().map(|text| markdown_text_block(text)).collect()
}
