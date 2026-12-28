//! Declarative requirements for a negative check result. Partial evidence can still produce findings;
//! it cannot establish that an unobserved problem is absent. Requirements live beside each check.

use crate::SnapshotDraft as Snapshot;
use crate::engines::evidence::evidence_of;
use culprit_check_kit::evidence::requirements::{ScanEvidenceSource, TableMeasureFacts, table_is_measured};
use culprit_check_kit::guessed_filters::guesses_are_known;
use culprit_model::{LocalizedText, check_evidence::CheckEvidence, engine_access::EngineAccess};

use culprit_check_kit::evidence::requirements::{Beside, Observation, Requirement, TableMeasure};

pub fn assess_in(requirements: &[Requirement<'_>], s: &Snapshot, engine: EngineAccess) -> CheckEvidence {
    assess_registered(requirements, s, engine, Beside::default())
}

pub(super) fn assess_registered(
    requirements: &[Requirement<'_>],
    s: &Snapshot,
    engine: EngineAccess,
    beside: Beside<'_>,
) -> CheckEvidence {
    culprit_check_kit::evidence::requirements::assess_with(
        requirements,
        s,
        engine,
        &evidence_of(engine.resolved()),
        beside,
    )
}

pub fn index_catalog_in(s: &Snapshot, engine: EngineAccess) -> Option<LocalizedText> {
    culprit_check_kit::evidence::requirements::index_catalog_with(s, engine, &evidence_of(engine.resolved()))
}

pub fn index_catalog_for_table_in(
    s: &Snapshot,
    schema: &str,
    table: &str,
    engine: EngineAccess,
) -> Option<LocalizedText> {
    culprit_check_kit::evidence::requirements::index_catalog_for_table_with(
        s,
        schema,
        table,
        engine,
        &evidence_of(engine.resolved()),
    )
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

    fn identity(&self) -> Option<&culprit_model::identity::DatabaseIdentity> {
        self.identity.as_ref()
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

    fn unindexed_foreign_keys_are_sized(&self) -> bool {
        crate::analysis::indexes::unindexed_foreign_keys_are_sized(self)
    }

    fn filtered_scans_are_measured(&self, position: usize, engine: EngineAccess) -> bool {
        crate::analysis::indexes::filtered_scans_are_measured(self, position, engine)
    }

    fn has_settings(&self) -> bool {
        !self.settings.is_empty()
    }

    fn has_histograms(&self) -> bool {
        self.histograms.is_some()
    }

    fn guesses_are_known(&self, position: usize) -> bool {
        let tables = self.tables.iter().map(|table| (table.schema.as_str(), table.name.as_str(), table.rows));
        self.queries()
            .get(position)
            .and_then(|query| query.plan.as_ref())
            .is_some_and(|plan| guesses_are_known(plan.portable(), &self.server.engine, &self.server.database, tables))
    }

    fn has_waits(&self) -> bool {
        !self.waits.is_empty() && self.waits.iter().all(|wait| wait.wait_ms.is_some())
    }

    fn indexes(&self) -> Vec<&culprit_model::catalog::IndexStat> {
        self.indexes.iter().map(|index| &index.base).collect()
    }

    fn tables_empty(&self) -> bool {
        self.tables.is_empty()
    }

    fn all_tables_measured(&self, measure: TableMeasure) -> bool {
        self.tables.iter().all(|t| {
            let facts = TableMeasureFacts {
                rows: t.rows,
                planner_rows: t.storage.as_ref().and_then(|v| v.planner_rows),
                is_heap: t.is_heap,
                dead_rows: t.dead_rows,
                xid_age: t.xid_age,
                updates: t.updates,
                bloat_bytes: t.storage.as_ref().and_then(|v| v.bloat_bytes),
                hot_updates: t.storage.as_ref().and_then(|v| v.hot_updates),
                lob_bytes: t.lob_bytes,
                row_bytes: t.in_row_bytes.or(t.data_bytes),
                seq_rows_read: t.seq_rows_read,
                modifications_since_analyze: t.modifications_since_analyze,
                has_storage: t.storage.is_some(),
            };
            table_is_measured(facts, measure, || {
                let indexes = self.indexes_on(&t.schema, &t.name).map(|index| &index.base);
                culprit_check_kit::index_findings::table_write_total(Some(&t.base), indexes).is_some()
            })
        })
    }

    fn tables(&self) -> Vec<&culprit_model::catalog::TableStat> {
        self.tables.iter().map(|table| &table.base).collect()
    }

    fn index_usage_scope(&self) -> Option<culprit_model::catalog::IndexUsageScope> {
        self.index_usage_scope()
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
        use culprit_model::own_facts::DescribesScan;
        self.native.as_ref().is_some_and(DescribesScan::has_plan_cache)
    }
}
