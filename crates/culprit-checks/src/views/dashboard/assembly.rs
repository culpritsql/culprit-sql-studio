//! Compose all tiles from the observations and assessments of the same admitted scan.
use culprit_check_kit::workload_finding::window_phrase;
use culprit_model::{
    Environment,
    coverage::sources,
    deadlock::DeadlockReport,
    finding::{Finding, RecordedFindingMessages},
    i18n::ReportText,
    reports::{
        advice::IndexAdvice,
        dashboard::{Dashboard, Tile},
    },
    resources::StorageIdentities,
    t,
    waits::WaitsReport,
    workload::{PlanVariant, QueryCosts},
};
use culprit_protocol::activity::ACTIVITY_SESSIONS_SOURCE;

use super::{
    database_time,
    deadlocks::{self, DeadlocksTileInput},
    evidence::{DashboardFindings, DashboardQueries, DashboardReadings},
    findings,
    health::OperationalTiles,
    indexes,
    plans::DashboardPlans,
    right_now,
    signal_tiles::{self, ConnectionsTileInput, FailuresTileInput, LockedCheckSummary, StatisticsTileInput},
    summarize, top_queries,
};

pub struct DashboardReport<'a> {
    pub readings: DashboardReadings<'a>,
    pub report_id: &'a str,
    pub connection: &'a str,
    pub environment: Environment,
    pub taken_at: &'a str,
    pub storage: StorageIdentities<'a>,
    pub deadlocks: Option<&'a DeadlockReport>,
    pub waits: Option<WaitsReport>,
    pub locked: Vec<LockedCheckSummary<'a>>,
    pub connection_details: &'a [&'a str],
}

pub struct DashboardAnalysis<'a> {
    pub findings: &'a DashboardFindings<'a>,
    pub plans: DashboardPlans<'a>,
    pub indexes: IndexAdvice,
}

impl DashboardReport<'_> {
    /// `operations` words the tiles of the engine itself.
    pub fn render<'a, P, C: AsRef<QueryCosts>, R, W, F: RecordedFindingMessages + 'a>(
        self,
        assessment: &DashboardAnalysis<'_>,
        operations: OperationalTiles,
        queries: &DashboardQueries<'_, P, C, PlanVariant<R>, W>,
        all_findings: impl IntoIterator<Item = &'a Finding<F>>,
        logged_failures: impl Iterator<Item = f64>,
    ) -> Dashboard {
        let input = &self.readings;
        let profile = input.access.profile();
        let workload = queries.workload;
        let DashboardAnalysis { findings, plans, indexes } = assessment;
        let failures = operations.failures.unwrap_or_else(|| match logged_failures.reduce(|a, b| a + b) {
            Some(count) => signal_tiles::logged_errors_tile(count, findings),
            None => signal_tiles::failures(FailuresTileInput { queries, server: input.server, profile, findings }),
        });
        let tiles = vec![
            database_time::db_time(queries),
            findings::findings(workload, all_findings),
            top_queries::top_queries(queries),
            input.waits(self.waits.as_ref(), workload),
            right_now::not_read(profile),
            operations.health,
            self.deadlock_tile(findings),
            indexes::indexes(indexes, workload.is_some()),
            plans.tile(input.server),
            input.storage(findings, self.storage),
            input.connections(findings, operations.connection_source, self.connection_details),
            operations.replication,
            failures,
            signal_tiles::statistics(StatisticsTileInput {
                server: input.server,
                workload,
                profile,
                planned_count: plans.total_captured(),
                findings,
                locked: &self.locked,
                storage_full_warning: operations.statistics_warning,
                slow_log_note: input.collector_note(&[sources::WORKLOAD]),
            }),
        ];
        let mut dashboard = Dashboard {
            connection: self.connection.to_owned(),
            engine: input.server.engine.clone(),
            product: input.server.product.clone(),
            database: input.server.database.clone(),
            environment: self.environment,
            report_id: self.report_id.to_owned(),
            taken_at: self.taken_at.to_owned(),
            coverage: workload
                .map(|w| t!("view.dashboard.coverage", source = w.source_name(), window = window_phrase(w)))
                .map(ReportText::display_only),
            headline: String::new(),
            attention: Vec::new(),
            tiles,
        };
        summarize(&mut dashboard);
        dashboard
    }

    fn deadlock_tile(&self, findings: &DashboardFindings<'_>) -> Tile {
        let input = &self.readings;
        deadlocks::deadlocks(DeadlocksTileInput {
            deadlocks: self.deadlocks,
            server: input.server,
            taken_at: self.taken_at,
            access: input.access,
            collector_note: input.collector_note(&[sources::DEADLOCKS]),
            findings,
        })
    }
}

impl DashboardReadings<'_> {
    fn connections(&self, findings: &DashboardFindings<'_>, source: Option<&str>, detail_signal_keys: &[&str]) -> Tile {
        let collector_note = match source {
            Some(name) => self.collector_note(&[name, ACTIVITY_SESSIONS_SOURCE]),
            None => self.collector_note(&[ACTIVITY_SESSIONS_SOURCE]),
        };
        signal_tiles::connections(ConnectionsTileInput {
            signals: self.pressure.map(|p| p.signals.as_slice()),
            server_version: &self.server.version,
            profile: self.access.profile(),
            collector_note,
            findings,
            detail_signal_keys,
        })
    }
}
