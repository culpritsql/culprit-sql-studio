//! Declarative requirements for a negative check result. Partial evidence can still produce findings;
//! it cannot establish that an unobserved problem is absent. Requirements live beside each check.

use crate::SnapshotDraft as Snapshot;
use culprit_check_kit::evidence::requirements::{ScanEvidenceSource, TableMeasureFacts, table_is_measured};
use culprit_model::{check_evidence::CheckEvidence, coverage::SourceState, engine_access::EngineAccess};

use culprit_check_kit::evidence::requirements::{Observation, Requirement, TableMeasure};

struct NativeEvidence {
    spec: &'static dyn crate::engines::NativeEngineSpec,
    observation: Option<bool>,
}

impl NativeEvidence {
    fn new(engine: EngineAccess) -> Self {
        Self { spec: crate::native_spec(engine.resolved()), observation: None }
    }
}

impl culprit_check_kit::evidence::requirements::EvidenceContribution<Snapshot> for NativeEvidence {
    fn policy(&self) -> culprit_check_kit::evidence::requirements::EvidencePolicy {
        self.spec.evidence_policy()
    }

    fn additional_observation(&self, _: &Snapshot) -> Option<bool> {
        self.observation
    }

    fn verifies_index_catalog_sharding(&self) -> bool {
        self.spec.verifies_index_catalog_sharding()
    }

    fn index_catalog_problem(&self, source: &Snapshot, judged: &dyn Fn(&str, &str) -> bool) -> Option<String> {
        self.spec.index_catalog_problem(source, judged)
    }

    fn configuration_applicability_problem(&self, source: &Snapshot) -> Option<String> {
        self.spec.configuration_applicability_problem(source)
    }

    fn query_has_internal_retries(&self, source: &Snapshot, query_id: &str) -> bool {
        source
            .workload
            .as_ref()
            .and_then(|w| w.query(query_id))
            .is_some_and(|query| self.spec.has_statement_retry_total(query))
    }
}

pub fn assess_in(requirements: &[Requirement<'_>], s: &Snapshot, engine: EngineAccess) -> CheckEvidence {
    assess_registered(requirements, s, engine, None)
}

pub(super) fn assess_registered(
    requirements: &[Requirement<'_>],
    s: &Snapshot,
    engine: EngineAccess,
    observation: Option<bool>,
) -> CheckEvidence {
    let contribution = NativeEvidence { observation, ..NativeEvidence::new(engine) };
    culprit_check_kit::evidence::requirements::assess_with(requirements, s, engine, &contribution)
}

pub fn index_catalog_in(s: &Snapshot, engine: EngineAccess) -> Option<String> {
    let contribution = NativeEvidence::new(engine);
    culprit_check_kit::evidence::requirements::index_catalog_with(s, engine, &contribution)
}

pub fn index_catalog_for_table_in(s: &Snapshot, schema: &str, table: &str, engine: EngineAccess) -> Option<String> {
    let contribution = NativeEvidence::new(engine);
    culprit_check_kit::evidence::requirements::index_catalog_for_table_with(s, schema, table, engine, &contribution)
}

impl ScanEvidenceSource for Snapshot {
    type Plan = culprit_portable_roster::BuiltinPlan;
    type Costs = crate::QueryCosts;
    type Variant = crate::PlanVariant;
    type Wait = crate::WaitStat;

    fn sources(&self) -> &[culprit_model::coverage::SourceOutcome] {
        &self.sources
    }

    fn server(&self) -> &culprit_model::ServerInfo {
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

    fn deadlocks(&self) -> Option<&culprit_model::deadlock::DeadlockReport> {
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
                .source_outcome(culprit_model::coverage::sources::STATISTICS)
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

    fn posture(&self) -> Option<&culprit_model::posture::PostureSnapshot> {
        self.posture()
    }

    fn has_plan_cache(&self) -> bool {
        self.plan_cache.is_some()
    }
}
