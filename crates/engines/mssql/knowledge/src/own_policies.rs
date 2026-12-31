//! What SQL Server answers about itself, without a scan or a saved read.

use crate::catalog::{self, settings::SettingsCatalog};
use crate::read_sources::resources as resource_reads;
use crate::resources::counter_samples::{CounterReadBinding, claims_mssql_counter_set};
use crate::{
    agent_jobs, analysis_policy, config_check, own_reports::MssqlReport, query_store, redact, replication,
    request_policy, sources, sql_lint, wait_policy, worker_queue,
};
use culprit_check_kit::own_policies::{
    CounterPolicy, CounterSharing, DashboardPolicy, NoReplication, OwnEngine, OwnPolicies, ReplicationPolicy,
    SavedSetting, SettingPolicy,
};
use culprit_check_kit::replication::LagAdvice;
use culprit_check_kit::worker_queue::WorkerPressureWords;
use culprit_model::reports::dashboard::TileStatus;
use culprit_protocol::settings::SettingObservation;

pub static ENGINE: OwnEngine = OwnEngine {
    analysis: &analysis_policy::ANALYSIS_POLICY,
    policies: OwnPolicies {
        evidence: analysis_policy::EVIDENCE_POLICY,
        sources: &sources::SCAN_SOURCES,
        editor_catalog: Some(catalog::EDITOR_CATALOG),
        sql_lint: &sql_lint::CONTRIBUTION,
        wait_rules: &wait_policy::RULES,
        waits: &wait_policy::WAITS,
        history_wording: Some(query_store::periods::HISTORY_WORDING),
        partitions: None,
        jobs: Some(&agent_jobs::JOBS_SECTION),
        generic_sections: || MssqlReport::LABELS,
        cleanup: None,
        worker_pressure: Some(WorkerPressureWords { idle: None, fix: None, queue: Some(worker_queue::words) }),
        connection_outcomes: None,
        counters: CounterPolicy {
            owns: Some(claims_mssql_counter_set),
            admits: Some(|sample, observed| CounterReadBinding::from_observation(sample, observed).is_some()),
            sharing: CounterSharing::Own(redact::share_resource_counters),
        },
        statement_error: None,
        statement_member: None,
        only_in_its_log: None,
        replication: Some(ReplicationPolicy {
            owns_view: replication::samples::owns_view,
            own_facts_only: true,
            topology: Some(replication::samples::topology_coverage_valid),
            known_property: None,
            channel: None,
            advice: LagAdvice {
                stopped: None,
                inspect_slot: None,
                measures_seconds: Some(replication::measures_seconds),
            },
            limitations: Some(replication::coverage_limitations),
            rows: None,
        }),
        settings: SettingPolicy {
            plain: Some(|row| catalog::settings::project_observation(row).map(SavedSetting::Configured)),
            proves: proves_finding,
        },
        requests: Some(request_policy::REQUEST_POLICY),
        dashboard: Some(DashboardPolicy {
            pressure_source: Some(resource_reads::PERFORMANCE_COUNTERS.id),
            connection_source: Some(resource_reads::LOGINS.id),
            no_replication: NoReplication {
                status: TileStatus::Good,
                words: culprit_model::key!("view.dashboard.replication.none_mssql"),
            },
            statistics_warning: Some(query_store::settings::storage_warning),
        }),
    },
};

/// A finding of the configuration check can combine several settings of one catalog.
fn proves_finding(setting: &SettingObservation, subject: &str) -> bool {
    SettingsCatalog::recorded(setting)
        .is_some_and(|catalog| config_check::subjects::includes_field(subject, catalog, &setting.name))
}
