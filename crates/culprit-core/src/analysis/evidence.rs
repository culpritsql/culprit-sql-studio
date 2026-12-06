//! Declarative requirements for a negative check result. Partial evidence can still produce findings;
//! it cannot establish that an unobserved problem is absent. Requirements live beside each check.

use crate::{CheckEvidence, EngineAccess, SnapshotDraft as Snapshot, SourceState, source_id};
use culprit_check_kit::evidence::requirements::{
    EvidencePlanVariant, EvidenceQueryCosts, EvidenceTemporaryWork, ScanEvidenceSource, TableMeasureFacts,
    plan_variant_is_measured, table_is_measured,
};

// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_check_kit::evidence::requirements::{
    Observation, PostureMeasure, QueryMeasure, TableMeasure, source_failed,
};

// bridge(core-cut): concrete Core alias specializing `Requirement` to `SnapshotDraft` for `check!` and `assess_in`
pub type Requirement<'a> = culprit_check_kit::evidence::requirements::Requirement<'a, Snapshot>;

struct NativeEvidence(&'static dyn crate::engines::NativeEngineSpec);

impl culprit_check_kit::evidence::requirements::EvidenceContribution<Snapshot> for NativeEvidence {
    fn policy(&self) -> culprit_check_kit::evidence::requirements::EvidencePolicy {
        self.0.evidence_policy()
    }

    fn verifies_index_catalog_sharding(&self) -> bool {
        self.0.verifies_index_catalog_sharding()
    }

    fn index_catalog_problem(&self, source: &Snapshot, judged: &dyn Fn(&str, &str) -> bool) -> Option<String> {
        self.0.index_catalog_problem(source, judged)
    }

    fn configuration_applicability_problem(&self, source: &Snapshot) -> Option<String> {
        self.0.configuration_applicability_problem(source)
    }

    fn query_has_internal_retries(&self, source: &Snapshot, query_id: &str) -> bool {
        source
            .workload
            .as_ref()
            .and_then(|w| w.query(query_id))
            .and_then(|q| self.0.query_retries(q))
            .is_some_and(|(_, retries)| retries.total.is_some())
    }
}

pub fn assess_in(requirements: &[Requirement<'_>], s: &Snapshot, engine: EngineAccess) -> CheckEvidence {
    let contribution = NativeEvidence(crate::native_spec(engine.resolved()));
    culprit_check_kit::evidence::requirements::assess_with(requirements, s, engine, &contribution)
}

pub fn index_catalog_in(s: &Snapshot, engine: EngineAccess) -> Option<String> {
    let contribution = NativeEvidence(crate::native_spec(engine.resolved()));
    culprit_check_kit::evidence::requirements::index_catalog_with(s, engine, &contribution)
}

pub fn index_catalog_for_table_in(s: &Snapshot, schema: &str, table: &str, engine: EngineAccess) -> Option<String> {
    let contribution = NativeEvidence(crate::native_spec(engine.resolved()));
    culprit_check_kit::evidence::requirements::index_catalog_for_table_with(s, schema, table, engine, &contribution)
}

impl EvidenceQueryCosts for crate::QueryCosts {
    fn has_failures(&self) -> bool {
        self.failed.is_some() || self.aborted.is_some()
    }

    fn has_planning(&self) -> bool {
        self.plan_ms.is_some()
    }

    fn has_jit(&self) -> bool {
        self.jit_ms.is_some()
    }

    fn has_log_bytes(&self) -> bool {
        self.log_bytes.is_some()
    }

    fn has_parallel_workers(&self) -> bool {
        self.parallel_workers.as_ref().and_then(|w| w.counts()).is_some()
    }
}

impl EvidencePlanVariant for crate::PlanVariant {
    fn is_measured_variant(&self) -> bool {
        plan_variant_is_measured(
            self.executions,
            self.mean_time_ms,
            self.first_seen.as_deref(),
            self.last_seen.as_deref(),
        )
    }
}

impl EvidenceTemporaryWork for crate::StatementTemporaryWork {
    fn has_measurements(&self) -> bool {
        crate::StatementTemporaryWork::has_measurements(self)
    }
}

impl ScanEvidenceSource for Snapshot {
    type Plan = crate::Plan;
    type Costs = crate::QueryCosts;
    type Variant = crate::PlanVariant;
    type Wait = crate::WaitStat;
    type TemporaryWork = crate::StatementTemporaryWork;

    fn sources(&self) -> &[crate::SourceOutcome] {
        &self.sources
    }

    fn server(&self) -> &crate::ServerInfo {
        &self.server
    }

    fn taken_at(&self) -> &str {
        &self.taken_at
    }

    fn workload(&self) -> Option<&crate::Workload> {
        self.workload.as_ref()
    }

    fn pressure(&self) -> Option<&culprit_model::resources::Pressure> {
        self.pressure.as_ref().map(|p| &p.base)
    }

    fn deadlocks(&self) -> Option<&crate::DeadlockReport> {
        self.deadlocks.as_ref()
    }

    fn has_foreign_keys(&self) -> bool {
        !self.foreign_keys.is_empty()
    }

    fn has_settings(&self) -> bool {
        !self.settings.is_empty()
    }

    fn has_statistics_evidence(&self) -> bool {
        !self.statistics.is_empty()
            || self
                .source_outcome(source_id::STATISTICS)
                .is_some_and(|o| matches!(o.state, SourceState::Collected | SourceState::Empty))
            || (!self.tables.is_empty() && self.tables.iter().all(|t| t.modifications_since_analyze.is_some()))
    }

    fn has_histograms(&self) -> bool {
        self.histograms.is_some()
    }

    fn has_waits(&self) -> bool {
        !self.waits.is_empty()
    }

    fn index_read_counters_since(&self) -> Vec<Option<&str>> {
        self.indexes.iter().filter(|i| i.reads.is_some()).map(|i| i.counters_since.as_deref()).collect()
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

    fn index_usage_covers_all_read_members(&self) -> bool {
        crate::analysis::indexes::index_usage_covers_all_read_members(self)
    }

    fn has_native_observation(&self, observation: Observation) -> bool {
        match observation {
            Observation::Spaces => self.spaces().next().is_some(),
            Observation::Sequences => self.sequences().next().is_some(),
            Observation::OperationalCounters => self.counters().next().is_some(),
            Observation::RequestCounts | Observation::SyncStatsWaits => false,
        }
    }

    fn posture(&self) -> Option<&crate::PostureSnapshot> {
        self.posture()
    }

    fn has_plan_cache(&self) -> bool {
        self.plan_cache.is_some()
    }
}
