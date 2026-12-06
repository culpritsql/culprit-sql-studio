//! Declarative requirements for a negative check result. Partial evidence can still produce findings;
//! it cannot establish that an unobserved problem is absent. Requirements live beside each check.

use crate::{CheckEvidence, EngineAccess, SnapshotDraft as Snapshot, SourceState, source_id};
use culprit_check_kit::evidence::requirements::{
    ScanEvidenceSource, TableMeasureFacts, parameter_spread_is_measured, plan_variant_is_measured, table_is_measured,
    timeline_is_measured, variance_is_measured,
};
use culprit_model::t;

// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_check_kit::evidence::requirements::{
    Observation, PostureMeasure, QueryMeasure, TableMeasure, index_catalog_for_table_in, index_catalog_in,
    source_failed,
};

// bridge(core-cut): removed by the Core re-export sweep
pub type Requirement<'a> = culprit_check_kit::evidence::requirements::Requirement<'a, Snapshot>;

pub fn assess_in(requirements: &[Requirement<'_>], s: &Snapshot, engine: EngineAccess) -> CheckEvidence {
    culprit_check_kit::evidence::requirements::assess_in(requirements, s, engine)
}

impl ScanEvidenceSource for Snapshot {
    fn sources(&self) -> &[crate::SourceOutcome] {
        &self.sources
    }

    fn index_catalog_missing_sharding(&self, judged: &dyn Fn(&str, &str) -> bool) -> bool {
        self.indexes.iter().filter(|index| judged(&index.schema, &index.table)).any(|index| index.docdb.is_none())
    }

    fn has_foreign_keys(&self) -> bool {
        !self.foreign_keys.is_empty()
    }

    fn index_usage_covers_all_read_members(&self) -> bool {
        crate::analysis::indexes::index_usage_covers_all_read_members(self)
    }

    fn watched_long_enough(&self, profile: &crate::Profile) -> bool {
        crate::analysis::indexes::watched_long_enough_in(self, profile)
    }

    fn has_observation(&self, observation: Observation) -> bool {
        match observation {
            Observation::RequestCounts => self.queries().iter().any(|q| q.requests.is_some()),
            Observation::Spaces => self.spaces().next().is_some(),
            Observation::Sequences => self.sequences().next().is_some(),
            Observation::OperationalCounters => self.counters().next().is_some(),
            Observation::SyncStatsWaits => !self.waits.is_empty() || self.queries().iter().any(|q| !q.waits.is_empty()),
        }
    }

    fn has_statistics_evidence(&self) -> bool {
        !self.statistics.is_empty()
            || self
                .source_outcome(source_id::STATISTICS)
                .is_some_and(|o| matches!(o.state, SourceState::Collected | SourceState::Empty))
            || (!self.tables.is_empty() && self.tables.iter().all(|t| t.modifications_since_analyze.is_some()))
    }

    fn pressure(&self) -> Option<&culprit_model::resources::Pressure> {
        self.pressure.as_ref().map(|p| &p.base)
    }

    fn has_settings(&self) -> bool {
        !self.settings.is_empty()
    }

    fn configuration_applicability_problem(&self) -> Option<String> {
        postgres_settings_problem(self)
    }

    fn deadlocks(&self) -> Option<&crate::DeadlockReport> {
        self.deadlocks.as_ref()
    }

    fn posture(&self) -> Option<&crate::PostureSnapshot> {
        self.posture()
    }

    fn has_workload(&self) -> bool {
        self.workload.is_some()
    }

    fn no_workload_reason(&self) -> Option<String> {
        self.no_workload_reason()
    }

    fn has_plan_cache(&self) -> bool {
        self.plan_cache.is_some()
    }

    fn workload_absence_problem(&self) -> Option<String> {
        self.workload_absence_problem()
    }

    fn workload_query_count(&self) -> usize {
        self.queries().len()
    }

    fn workload_has_all_plans(&self) -> bool {
        self.queries().iter().all(|q| q.plan.is_some())
    }

    fn workload_timeline_len(&self) -> usize {
        self.workload.as_ref().and_then(|w| w.timeline.as_ref()).map_or(0, |t| t.len())
    }

    fn assessed_query_ids(&self, measure: QueryMeasure, engine: EngineAccess) -> Vec<String> {
        let Some(w) = &self.workload else { return Vec::new() };
        w.queries
            .iter()
            .filter(|q| {
                let costs = |f: fn(&crate::QueryCosts) -> bool| q.costs.as_ref().is_some_and(f);
                match measure {
                    QueryMeasure::Timeline => timeline_is_measured(w.timeline.as_ref(), q.trend.as_ref()),
                    QueryMeasure::PlanVariants => {
                        q.workload_plans().len() >= 2
                            && q.workload_plans().iter().all(|p| {
                                plan_variant_is_measured(
                                    p.executions,
                                    p.mean_time_ms,
                                    p.first_seen.as_deref(),
                                    p.last_seen.as_deref(),
                                )
                            })
                    }
                    QueryMeasure::Variance => variance_is_measured(q.stddev_time_ms, q.max_time_ms, q.executions),
                    QueryMeasure::ParameterSpread => {
                        q.workload_plans().len() >= 2 || parameter_spread_is_measured(q.spread.as_ref())
                    }
                    QueryMeasure::Failures => costs(|c| c.failed.is_some() || c.aborted.is_some()),
                    QueryMeasure::Planning => costs(|c| c.plan_ms.is_some()),
                    QueryMeasure::Jit => costs(|c| c.jit_ms.is_some()),
                    QueryMeasure::LogBytes => costs(|c| c.log_bytes.is_some()),
                    QueryMeasure::Rows => q.rows_per_execution().is_some(),
                    QueryMeasure::Histograms => self.histograms.is_some(),
                    QueryMeasure::ParallelWorkers => {
                        costs(|c| c.parallel_workers.as_ref().and_then(|w| w.counts()).is_some())
                    }
                    QueryMeasure::InternalRetries => crate::native_spec(engine.resolved())
                        .query_retries(q)
                        .is_some_and(|(_, retries)| retries.total.is_some()),
                    QueryMeasure::TemporaryWork => {
                        q.temporary_work.as_ref().is_some_and(|work| work.has_measurements())
                    }
                    QueryMeasure::Waits(class) => q.measured_wait_ms(class).is_some(),
                    QueryMeasure::Plans => q.plan.is_some(),
                    _ => true,
                }
            })
            .map(|q| q.id.clone())
            .collect()
    }

    fn tables_empty(&self) -> bool {
        self.tables.is_empty()
    }

    fn all_tables_measured(&self, measure: TableMeasure) -> bool {
        self.tables.iter().all(|t| {
            let facts = TableMeasureFacts {
                rows: t.rows,
                is_heap: t.is_heap,
                dead_rows: t.dead_rows,
                xid_age: t.xid_age,
                updates: t.updates,
                bloat_bytes: t.storage.as_ref().and_then(|v| v.bloat_bytes),
                hot_updates: t.storage.as_ref().and_then(|v| v.hot_updates),
                lob_bytes: t.lob_bytes,
                total_bytes: t.total_bytes,
                seq_rows_read: t.seq_rows_read,
            };
            table_is_measured(facts, measure, || {
                crate::analysis::indexes::measured_writes(self, &t.schema, &t.name).is_some()
            })
        })
    }
}

// Cut 5: moves to culprit-postgres-knowledge.
fn postgres_settings_problem(snapshot: &Snapshot) -> Option<String> {
    use crate::telemetry::PostgresSettingsAdviceLimit as Limit;
    let advice = snapshot.postgres_configuration()?;
    if advice.limitations.contains(&Limit::RecoveryMaintenanceInactive) {
        Some(t!("engine.collected_analysis.recovery_settings"))
    } else if advice.limitations.iter().any(|issue| {
        matches!(issue, Limit::MissingAcquisition | Limit::UnqualifiedAcquisition | Limit::InvalidObservation)
    }) {
        Some(t!("evidence.postgres.settings_acquisition_unavailable"))
    } else if !advice.is_complete() {
        Some(t!("engine.collected_analysis.partial_settings"))
    } else {
        None
    }
}
