//! Ordered contribution of owner-specific sections to a prepared report.

use culprit_check_kit::preparation::PreparationStep;

/// The host adapts the retained evidence and publishes concrete report fields.
pub trait OperationalSections {
    fn suspect_pages(&mut self);
    fn memory_failures(&mut self);
    fn request_memory(&mut self);
    fn page_waits(&mut self);
    fn task_space(&mut self);
    fn query_compilation(&mut self);
    fn compiler_admission(&mut self);
    fn performance_counters(&mut self);
    fn counter_ratios(&mut self);
    fn configured_log_rates(&mut self);
    fn hyperscale_log_components(&mut self);
    fn memory_clerks(&mut self);
    fn tempdb_metadata_memory(&mut self);
    fn managed_instance_resources(&mut self);
    fn table_memory(&mut self);
    fn full_text_populations(&mut self);
    fn change_capture(&mut self);
    fn database_properties(&mut self);
    fn pool_settings(&mut self);
    fn table_full_text(&mut self);
    fn table_temporal(&mut self);
    fn index_configuration(&mut self);
    fn indexed_views(&mut self);
    fn storage(&mut self);
    fn instance_resources(&mut self);
    fn numa_nodes(&mut self);
    fn page_server_reads(&mut self);
    fn query_wait_fragments(&mut self);
    fn runtime_fragments(&mut self);
    fn completed_spills(&mut self);
    fn cleanup(&mut self);
}
pub fn steps<Host: OperationalSections>() -> [PreparationStep<fn(&mut Host)>; 31] {
    [
        PreparationStep::new(0, Host::suspect_pages),
        PreparationStep::new(1, Host::memory_failures),
        PreparationStep::new(3, Host::request_memory),
        PreparationStep::new(5, Host::page_waits),
        PreparationStep::new(6, Host::task_space),
        PreparationStep::new(7, Host::query_compilation),
        PreparationStep::new(8, Host::compiler_admission),
        PreparationStep::new(11, Host::performance_counters),
        PreparationStep::new(12, Host::counter_ratios),
        PreparationStep::new(17, Host::configured_log_rates),
        PreparationStep::new(18, Host::hyperscale_log_components),
        PreparationStep::new(19, Host::memory_clerks),
        PreparationStep::new(20, Host::tempdb_metadata_memory),
        PreparationStep::new(21, Host::managed_instance_resources),
        PreparationStep::new(22, Host::table_memory),
        PreparationStep::new(23, Host::full_text_populations),
        PreparationStep::new(24, Host::change_capture),
        PreparationStep::new(25, Host::database_properties),
        PreparationStep::new(26, Host::pool_settings),
        PreparationStep::new(27, Host::table_full_text),
        PreparationStep::new(28, Host::table_temporal),
        PreparationStep::new(29, Host::index_configuration),
        PreparationStep::new(30, Host::indexed_views),
        PreparationStep::new(31, Host::storage),
        PreparationStep::new(32, Host::instance_resources),
        PreparationStep::new(33, Host::numa_nodes),
        PreparationStep::new(36, Host::page_server_reads),
        PreparationStep::new(37, Host::query_wait_fragments),
        PreparationStep::new(38, Host::runtime_fragments),
        PreparationStep::new(39, Host::completed_spills),
        PreparationStep::new(40, Host::cleanup),
    ]
}
