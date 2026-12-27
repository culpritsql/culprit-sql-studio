//! What only some engines know about a scan, its tables, its indexes and its statements. The unions are generated from
//! the list of engines. Each engine owns its facts, checks them against the scan and masks them for a shared copy.
use crate::SnapshotDraft;
use crate::engines::remote_reads::RemoteReadSummary;
use culprit_model::{
    catalog::{IndexStat, TableStat},
    native_counters::NativeCounterSet,
    own_facts::DescribesScan,
    resources::SpaceUsage,
};
use culprit_protocol::{
    CollectionTarget,
    own_rows::{Lends, LendsMut},
    own_scan::{LendsCatalog, LendsPlans, LentPlan, ScanMeasures, ScanSubject},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

culprit_knowledge_roster::engine_kept!(
    scan,
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
    #[serde(tag = "engine", content = "facts", rename_all = "lowercase", deny_unknown_fields)]
    #[ts(export)]
    pub enum NativeSnapshotFacts
);
culprit_knowledge_roster::engine_kept!(
    table,
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
    #[serde(tag = "engine", content = "facts", rename_all = "lowercase", deny_unknown_fields)]
    #[ts(export)]
    pub enum NativeTableFacts
);
culprit_knowledge_roster::engine_kept!(
    index,
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
    #[serde(tag = "engine", content = "facts", rename_all = "lowercase", deny_unknown_fields)]
    #[ts(export)]
    pub enum NativeIndexFacts
);
culprit_knowledge_roster::engine_kept!(
    query,
    /// What only one engine measures about a statement's runs.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
    #[serde(tag = "engine", content = "facts", rename_all = "lowercase", deny_unknown_fields)]
    #[ts(export)]
    pub enum NativeQueryCosts
);
culprit_knowledge_roster::engine_kept!(
    retries,
    /// How often a server repeated a statement by itself. Only one engine counts it, so the numbers stand alone.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
    #[serde(untagged)]
    #[ts(export)]
    pub enum NativeStatementRetries
);
culprit_knowledge_roster::engine_kept!(
    command,
    /// The command whose progress a server reports, as its engine names it.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(untagged)]
    #[ts(export)]
    pub enum NativeMaintenanceCommand
);
culprit_knowledge_roster::engine_kept!(
    wait,
    /// What such a command waits for.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(untagged)]
    #[ts(export)]
    pub enum NativeMaintenanceWait
);
culprit_knowledge_roster::engine_kept!(
    conflict,
    /// How often a replica stopped statements between two reads because they were in the way of its recovery.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(untagged)]
    #[ts(export)]
    pub enum NativeRecoveryConflict
);

/// Lend an engine its own facts. `None` if there are none, or if they are another engine's.
macro_rules! lends_own {
    ($($holder:ty: $union:ty),+ $(,)?) => {
        $(impl $holder {
            pub fn own<Own>(&self) -> Option<&Own>
            where
                $union: Lends<Own>,
            {
                self.native.as_ref()?.lend()
            }

            pub fn own_mut<Own>(&mut self) -> Option<&mut Own>
            where
                $union: LendsMut<Own>,
            {
                self.native.as_mut()?.lend_mut()
            }
        })+
    };
}
lends_own!(
    SnapshotDraft: NativeSnapshotFacts,
    crate::TableStat: NativeTableFacts,
    crate::IndexStat: NativeIndexFacts,
    crate::QueryCosts: NativeQueryCosts,
);

impl<Own> Lends<Own> for SnapshotDraft
where
    NativeSnapshotFacts: Lends<Own>,
{
    fn lend(&self) -> Option<&Own> {
        self.own()
    }
}

impl<Own> Lends<Own> for crate::QueryCosts
where
    NativeQueryCosts: Lends<Own>,
{
    fn lend(&self) -> Option<&Own> {
        self.own()
    }
}

impl<Table, Index> LendsCatalog<Table, Index> for SnapshotDraft
where
    NativeTableFacts: Lends<Table>,
    NativeIndexFacts: Lends<Index>,
{
    fn tables<'a>(&'a self) -> impl Iterator<Item = (&'a TableStat, &'a Table)>
    where
        Table: 'a,
    {
        self.tables.iter().filter_map(|table| Some((&table.base, table.own()?)))
    }

    fn indexes<'a>(&'a self) -> impl Iterator<Item = (&'a IndexStat, &'a Index)>
    where
        Index: 'a,
    {
        self.indexes.iter().filter_map(|index| Some((&index.base, index.own()?)))
    }
}

impl ScanSubject for SnapshotDraft {
    fn is_about(&self, target: &CollectionTarget) -> bool {
        self.matches_captured_database(target)
    }
}

impl ScanMeasures for SnapshotDraft {
    fn counters(&self) -> &[NativeCounterSet] {
        self.pressure.as_ref().and_then(|pressure| pressure.native.resource_counters.as_deref()).unwrap_or_default()
    }

    fn spaces(&self) -> impl Iterator<Item = &SpaceUsage> {
        SnapshotDraft::spaces(self)
    }
}

impl LendsPlans<RemoteReadSummary> for SnapshotDraft {
    fn statements_from(&self) -> Option<&str> {
        self.workload.as_ref().map(|workload| workload.source.as_str())
    }

    fn plans<'a>(&'a self) -> impl Iterator<Item = LentPlan<'a, RemoteReadSummary>>
    where
        RemoteReadSummary: 'a,
    {
        self.queries().iter().flat_map(|query| {
            query.plans.iter().filter_map(move |plan| {
                Some(LentPlan {
                    query_id: &query.id,
                    query_identity: query.native_identity.as_ref(),
                    plan_id: &plan.id,
                    plan_identity: plan.native_identity.as_ref(),
                    own: plan.page_server_reads.as_deref()?,
                })
            })
        })
    }
}

/// Each engine checks that its facts describe the database this snapshot names.
pub(super) fn validate_native_facts(
    server: &culprit_model::ServerInfo,
    identity: Option<&culprit_model::DatabaseIdentity>,
    facts: Option<&NativeSnapshotFacts>,
) -> culprit_model::Result<()> {
    facts.map_or(Ok(()), |facts| facts.validate(server, identity))
}
