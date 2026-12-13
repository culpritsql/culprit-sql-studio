//! One ordered selection of the native sections that the report preparer produced.

use super::*;
use crate::presentation::query_history::{self, Fragment};
use crate::reports::mssql::IndexedViewsReport;
use crate::reports::mssql::PerformanceCounterReport;
use crate::reports::mssql::TableMemoryReport;
use crate::reports::mssql::{CdcReport, ChangeFeedReport};
use crate::reports::mssql::{InstanceResourceReport, PoolSettingsReport};
use culprit_check_kit::replication::MemberReportView;
use culprit_core::{HistoricalSourceOverhead, IndexConfigurationReport, ProviderAcquisitionReport, SectionSet};
use culprit_model::presentation::section::markdown_text_block;
use culprit_mssql_portable::reports::managed_instance::ManagedInstanceResourceReport;

pub(crate) enum PreparedSection<'a> {
    ManagedInstance(&'a ManagedInstanceResourceReport),
    Pool(&'a PoolSettingsReport),
    Numa(&'a [InstanceResourceReport]),
    Cdc(&'a [CdcReport]),
    ChangeFeed(&'a [ChangeFeedReport]),
    GroupReplication(Vec<MemberReportView<'a>>),
    Galera(Vec<MemberReportView<'a>>),
    QueryHistory(Fragment<'a>),
    TableMemory(&'a [TableMemoryReport]),
    ProviderAcquisition(&'a ProviderAcquisitionReport),
    HistoricalAcquisition(&'a [HistoricalSourceOverhead]),
    IndexedViews(&'a [IndexedViewsReport]),
    IndexConfiguration(&'a [IndexConfigurationReport]),
    PerformanceCounters(&'a [PerformanceCounterReport]),
}

pub(crate) fn prepared_sections(report: &SectionSet) -> impl Iterator<Item = PreparedSection<'_>> {
    [
        report.managed_instance_resources().map(PreparedSection::ManagedInstance),
        report.pool_settings().map(PreparedSection::Pool),
        report.numa_nodes().map(PreparedSection::Numa),
        report.cdc().map(PreparedSection::Cdc),
        report.change_feed().map(PreparedSection::ChangeFeed),
        report.group_replication().map(|reports| {
            PreparedSection::GroupReplication(reports.iter().map(|report| report.public_view()).collect())
        }),
        report
            .galera()
            .map(|reports| PreparedSection::Galera(reports.iter().map(|report| report.public_view()).collect())),
    ]
    .into_iter()
    .flatten()
    .chain(query_history::prepared(report).map(PreparedSection::QueryHistory))
    .chain(
        [
            report.table_memory().map(PreparedSection::TableMemory),
            report.provider_acquisition().map(PreparedSection::ProviderAcquisition),
            report.source_acquisitions().filter(|items| !items.is_empty()).map(PreparedSection::HistoricalAcquisition),
            report.indexed_views().filter(|items| !items.is_empty()).map(PreparedSection::IndexedViews),
            report.index_configuration().filter(|items| !items.is_empty()).map(PreparedSection::IndexConfiguration),
            report.performance_counters().filter(|items| !items.is_empty()).map(PreparedSection::PerformanceCounters),
        ]
        .into_iter()
        .flatten(),
    )
}

/// Use only the prepared section views, never the originals or receipt documents.
pub fn scan_text(report: &SectionSet, full: bool) -> Vec<String> {
    let mut sections = Vec::new();
    for section in prepared_sections(report) {
        match section {
            PreparedSection::ManagedInstance(view) => sections.push(managed_instance_resources(view)),
            PreparedSection::Pool(view) => sections.push(pool_settings(view)),
            PreparedSection::Numa(views) => sections.extend(views.iter().map(instance_resources)),
            PreparedSection::Cdc(views) => sections.extend(views.iter().map(cdc)),
            PreparedSection::ChangeFeed(views) => sections.extend(views.iter().map(change_feed)),
            PreparedSection::GroupReplication(views) | PreparedSection::Galera(views) => {
                sections.extend(views.into_iter().map(member_replication))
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

pub fn scan_markdown(report: &SectionSet) -> String {
    scan_text(report, true).iter().map(|text| markdown_text_block(text)).collect()
}
