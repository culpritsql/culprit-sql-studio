//! SQL Server reports declare the source and population behind each saved section.
use culprit_check_kit::sections::DetailSection;
use culprit_model::{Result, SectionHeader};

pub fn counter_ratios(
    item: &culprit_mssql_portable::reports::performance::CounterRatioReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.current(&crate::ID)?.report(crate::resources::performance::ratios::REPORT_TITLE, &item.title, |sources| {
        sources.record(
            crate::read_sources::resources::PERFORMANCE_COUNTERS.id,
            item.source_state,
            item.source_reason.as_ref(),
        )
    })
}

pub fn configured_log_rates(
    item: &crate::configured_log_rates::ConfiguredLogRateReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.current(&crate::ID)?.measured(item.observed_rows).report(
        crate::configured_log_rates::REPORT_TITLE,
        &item.title,
        |sources| {
            sources.record(
                crate::resources::log_rates::CONFIGURED_LOG_RATES_SOURCE,
                item.source_state,
                item.source_reason.as_ref(),
            )
        },
    )
}

pub fn index_configuration<D>(
    items: &[crate::catalog::indexes::configuration_report::IndexConfigurationReport<D>],
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.group(
        crate::catalog::indexes::configuration_report::REPORT_TITLE,
        items,
        |item| &item.title,
        |sources, item| {
            let source = match &item.dataset {
                Some(culprit_protocol::DatasetFields::Tables) => culprit_model::coverage::sources::TABLES,
                Some(culprit_protocol::DatasetFields::Indexes) => culprit_model::coverage::sources::INDEXES,
                _ => return Ok(()),
            };
            sources.record(source, item.source_state, item.source_reason.as_ref())
        },
    )
}

pub fn indexed_views(
    items: &[crate::catalog::indexes::indexed_views_report::IndexedViewsReport],
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.group(
        crate::catalog::indexes::indexed_views_report::REPORT_TITLE,
        items,
        |item| &item.title,
        |sources, item| sources.outcome(&item.source),
    )
}

pub fn numa_nodes(
    items: &[crate::resources::instance::report::InstanceResourceReport],
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.group(
        crate::resources::instance::report::numa_nodes::REPORT_TITLE,
        items,
        |item| &item.title,
        |sources, item| {
            if let Some(nodes) = &item.numa_nodes {
                nodes.populations.iter().try_for_each(|population| {
                    sources.record(&population.native_source.source, population.source_state, None)
                })
            } else {
                sources.record(crate::resources::numa_nodes::MSSQL_NUMA_NODES_SOURCE, item.source_state, None)
            }
        },
    )
}

pub fn runtime_fragments<Ref, Read, Description>(
    item: &culprit_mssql_portable::reports::fragments::QueryRuntimeFragmentReport<Ref, Read, Description>,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.measured(item.observed_rows).report(
        crate::query_store::runtime_fragments::REPORT_TITLE,
        &item.title,
        |sources| sources.record(&item.source, item.source_state, item.source_reason.as_ref()),
    )
}

pub fn query_wait_fragments<Ref, Read, Description>(
    item: &crate::query_store::wait_fragments::QueryWaitFragmentReport<Ref, Read, Description>,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.measured(item.observed_rows).report(
        crate::query_store::wait_fragments::REPORT_TITLE,
        &item.title,
        |sources| sources.record(&item.source, item.source_state, item.source_reason.as_ref()),
    )
}

pub fn table_full_text(
    item: &culprit_mssql_portable::reports::catalog::TableFullTextReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.current(&crate::ID)?.measured(item.observed_rows).report(
        crate::catalog::tables::full_text_report::REPORT_TITLE,
        &item.title,
        |sources| {
            sources.record(culprit_model::coverage::sources::TABLES, item.source_state, item.source_reason.as_ref())
        },
    )
}

pub fn table_temporal(
    item: &culprit_mssql_portable::reports::catalog::TableTemporalReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.current(&crate::ID)?.measured(item.observed_rows).report(
        crate::catalog::tables::temporal_report::REPORT_TITLE,
        &item.title,
        |sources| {
            sources.record(culprit_model::coverage::sources::TABLES, item.source_state, item.source_reason.as_ref())
        },
    )
}

pub fn instance_resources(
    item: &crate::resources::instance::report::InstanceResourceReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.report(crate::resources::instance::report::REPORT_TITLE, &item.title, |sources| {
        sources.record(
            item.native_source
                .as_ref()
                .map_or(crate::resources::instance::INSTANCE_RESOURCES_SOURCE, |source| source.source.as_str()),
            item.source_state,
            None,
        )
    })
}

pub fn storage(
    item: &crate::resources::space::report::StorageReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section
        .measured(item.observed_rows)
        .report(crate::resources::space::report::REPORT_TITLE, &item.title, |sources| sources.outcomes(&item.sources))
}

pub fn performance_counters(
    items: &[crate::resources::performance::report::PerformanceCounterReport],
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.group(
        crate::resources::performance::report::REPORT_TITLE,
        items,
        |item| &item.title,
        |sources, item| {
            sources.record(
                item.native_source
                    .as_ref()
                    .map_or(crate::read_sources::resources::PERFORMANCE_COUNTERS.id, |source| source.source.as_str()),
                item.source_state,
                item.source_reason.as_ref(),
            )
        },
    )
}

pub fn memory_clerks(
    item: &crate::resources::memory_clerks::report::MemoryClerkReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.measured(item.observed_rows).report(
        crate::resources::memory_clerks::report::REPORT_TITLE,
        &item.title,
        |sources| {
            sources.record(
                item.native_source
                    .as_ref()
                    .map_or(crate::read_sources::resources::MEMORY_CLERKS.id, |source| source.source.as_str()),
                item.source_state,
                item.source_reason.as_ref(),
            )
        },
    )
}

pub fn tempdb_metadata_memory(
    item: &crate::resources::tempdb_metadata_memory::report::TempdbMetadataMemoryReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.measured(item.observed_rows).report(
        crate::resources::tempdb_metadata_memory::report::REPORT_TITLE,
        &item.title,
        |sources| sources.record(&item.native_source.source, item.source_state, None),
    )
}

pub fn table_memory(
    items: &[crate::operations::table_memory::TableMemoryReport],
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.group(
        crate::operations::table_memory::REPORT_TITLE,
        items,
        |item| &item.title,
        |sources, item| sources.outcome(&item.source),
    )
}

pub fn full_text_populations(
    items: &[crate::operations::full_text_populations::FullTextPopulationReport],
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.group(
        crate::operations::full_text_populations::REPORT_TITLE,
        items,
        |item| &item.title,
        |sources, item| sources.outcome(&item.source),
    )
}

pub fn database_properties(
    item: &crate::catalog::database_properties::DatabasePropertiesReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.report(crate::catalog::database_properties::REPORT_TITLE, &item.title, |sources| {
        sources.record(
            item.native_source
                .as_ref()
                .map_or(crate::catalog::database_properties::DATABASE_PROPERTIES_SOURCE, |source| {
                    source.source.as_str()
                }),
            item.source_state,
            None,
        )
    })
}

pub fn pool_settings(
    item: &crate::resources::pool::settings::report::PoolSettingsReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.measured(item.observed_rows).report(
        crate::resources::pool::settings::report::REPORT_TITLE,
        &item.title,
        |sources| {
            sources.record(
                item.native_source
                    .as_ref()
                    .map_or(crate::resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE, |source| {
                        source.source.as_str()
                    }),
                item.source_state,
                None,
            )
        },
    )
}

pub fn managed_instance_resources(
    item: &culprit_mssql_portable::reports::managed_instance::ManagedInstanceResourceReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.measured(item.observed_rows).report(
        crate::resources::managed_instance::report::REPORT_TITLE,
        &item.title,
        |sources| {
            sources.record(
                item.native_source
                    .as_ref()
                    .map_or(crate::read_sources::resources::MANAGED_INSTANCE_RESOURCES.id, |source| {
                        source.source.as_str()
                    }),
                item.source_state,
                None,
            )
        },
    )
}

pub fn completed_spills(
    item: &crate::plan_cache::runtime::spills_report::CompletedSpillReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.measured(item.observed_rows).report(
        crate::plan_cache::runtime::spills_report::REPORT_TITLE,
        &item.title,
        |sources| sources.outcomes(&item.sources),
    )
}

pub fn page_server_reads<Ref, Read>(
    item: &crate::query_store::page_server_reads::report::PageServerReadReport<Ref, Read>,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.measured(item.observed_rows).report(
        crate::query_store::page_server_reads::report::REPORT_TITLE,
        &item.title,
        |sources| sources.record(&item.source, item.source_state, item.source_reason.as_ref()),
    )
}

pub fn memory_failures<Source>(
    item: &culprit_protocol::reports::retained_failure_report::RetainedFailureReport<Source>,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.current(&crate::ID)?.report(crate::memory_failures::REPORT_TITLE, &item.title, |sources| {
        sources.record(
            crate::read_sources::resources::MEMORY_FAILURES.id,
            item.source_state,
            item.source_reason.as_ref(),
        )
    })
}

pub fn request_memory(
    item: &culprit_model::reports::memory_participants::MemoryParticipantsReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.current(&crate::ID)?.report(crate::request_work::memory::report::REPORT_TITLE, &item.title, |sources| {
        sources.record(
            culprit_model::Source::CURRENT_REQUEST_MEMORY.name,
            item.source_state,
            item.source_reason.as_ref(),
        )
    })
}

pub fn page_waits(
    item: &crate::request_work::page_waits::report::PageWaitReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.current(&crate::ID)?.report(crate::request_work::page_waits::report::REPORT_TITLE, &item.title, |sources| {
        sources.record(
            crate::read_sources::activity::PAGE_WAIT_TARGETS.id,
            item.source_state,
            item.source_reason.as_ref(),
        )
    })
}

pub fn task_space(
    item: &culprit_mssql_portable::reports::task_space::TaskSpaceReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.current(&crate::ID)?.report(crate::request_work::task_space::report::REPORT_TITLE, &item.title, |sources| {
        sources.record(crate::read_sources::activity::TASK_SPACE.id, item.source_state, item.source_reason.as_ref())
    })
}

pub fn query_compilation(
    item: &crate::query_store::compilation::report::CompilationReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.current(&crate::ID)?.report(crate::query_store::compilation::report::REPORT_TITLE, &item.title, |sources| {
        sources.record(
            crate::read_sources::query_store::QUERY_COMPILATION.id,
            item.source_state,
            item.source_reason.as_ref(),
        )
    })
}

pub fn compiler_admission(
    item: &culprit_mssql_portable::reports::admission::CompilerAdmissionReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.current(&crate::ID)?.report(crate::request_work::compiler::report::REPORT_TITLE, &item.title, |sources| {
        sources.record(
            crate::read_sources::query_store::COMPILATION_QUEUE.id,
            item.source_state,
            item.source_reason.as_ref(),
        )
    })
}

pub fn hyperscale_log_components(
    item: &crate::resources::hyperscale_log_components::HyperscaleLogComponentReport,
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.measured(item.observed_rows).report(
        crate::resources::hyperscale_log_components::REPORT_TITLE,
        &item.title,
        |sources| sources.record(&item.native_source.source, item.source_state, item.source_reason.as_ref()),
    )
}

pub fn cdc(items: &[crate::operations::cdc::CdcReport], section: DetailSection<'_>) -> Result<SectionHeader> {
    section.group(
        crate::operations::cdc::REPORT_TITLE,
        items,
        |item| &item.title,
        |sources, item| item.sources.iter().try_for_each(|source| sources.record(&source.source, source.state, None)),
    )
}

pub fn change_feed(
    items: &[crate::operations::change_feed::ChangeFeedReport],
    section: DetailSection<'_>,
) -> Result<SectionHeader> {
    section.group(
        crate::operations::change_feed::REPORT_TITLE,
        items,
        |item| &item.title,
        |sources, item| item.sources.iter().try_for_each(|source| sources.record(&source.source, source.state, None)),
    )
}
