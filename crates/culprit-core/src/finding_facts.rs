//! Core finding evidence with exact native or retained source bindings.

use culprit_mssql_portable::reports::statements::StatementGrantReference;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct FindingFacts {
    #[serde(flatten)]
    #[ts(flatten)]
    pub base: culprit_model::finding::FindingFacts,
    /// An exact original cached grant entry, independent of workload query references or current ownership.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub statement_grant: Option<StatementGrantReference>,
}

impl FindingFacts {
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    pub fn native_evidence_owners(&self) -> culprit_model::OwnerWalkResult<Vec<culprit_model::EngineId>> {
        culprit_model::OwnerVisitor::collect(self).map(|claims| claims.owners().to_vec())
    }
}

impl culprit_model::finding::RecordedFindingMessages for FindingFacts {
    fn finding_messages(&self) -> Option<&culprit_model::finding::FindingMessages> {
        Some(&self.base.messages)
    }

    fn finding_rule_id(&self) -> Option<&str> {
        self.base.rule_id.as_deref()
    }
}

impl std::ops::Deref for FindingFacts {
    type Target = culprit_model::finding::FindingFacts;

    fn deref(&self) -> &Self::Target {
        &self.base
    }
}

impl std::ops::DerefMut for FindingFacts {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.base
    }
}
