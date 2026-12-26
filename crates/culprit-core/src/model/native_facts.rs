//! What only some engines know about a scan, its tables, its indexes and its statements. The unions are generated from
//! the list of engines. Each engine owns its facts, checks them against the scan and masks them for a shared copy.
use culprit_model::own_facts::DescribesScan;
use culprit_protocol::own_rows::{Lends, LendsMut};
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
    crate::SnapshotDraft: NativeSnapshotFacts,
    crate::TableStat: NativeTableFacts,
    crate::IndexStat: NativeIndexFacts,
    crate::QueryCosts: NativeQueryCosts,
);

/// Each engine checks that its facts describe the database this snapshot names.
pub(super) fn validate_native_facts(
    server: &culprit_model::ServerInfo,
    identity: Option<&culprit_model::DatabaseIdentity>,
    facts: Option<&NativeSnapshotFacts>,
) -> culprit_model::Result<()> {
    facts.map_or(Ok(()), |facts| facts.validate(server, identity))
}
