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
    /// Who or what is responsible, in a scan. A finding of the collector has it beside itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub case: Option<Box<culprit_protocol::derived_diagnosis::DerivedCase>>,
}

impl FindingFacts {
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

impl culprit_model::finding::RecordedFindingMessages for FindingFacts {
    fn finding_messages(&self) -> Option<&culprit_model::finding::FindingMessages> {
        Some(&self.base.messages)
    }

    fn finding_rule_id(&self) -> Option<&str> {
        self.base.rule_id.as_deref()
    }

    fn finding_outlook(&self) -> Option<&culprit_model::outlook::Outlook> {
        self.base.finding_outlook()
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
