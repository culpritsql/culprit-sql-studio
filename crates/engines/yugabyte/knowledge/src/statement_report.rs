//! What the statement report has to know about the counters of one YugabyteDB node.
//!
//! Each node counts only what ran through it, so the report has the node in its name. The shares in it are shares of that
//! node's work, and nobody adds them up over nodes.
use crate::{
    family::{statement_selection::Work, statement_texts::is_of_another_user},
    statement_metrics::DocdbStatementMetrics,
    statements::{SOURCE, counter_member},
};
use culprit_check_kit::statement_report::{self, CountedServer};
use culprit_model::{
    EngineId, MeasurementScope, Result, SharedResourceIdentity, i18n::Message, message,
    runtime_measurement::StatementCounter,
};
use culprit_protocol::{CollectionStop, NativeReadContext, SourcePartition, StatementCounterSample};
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
pub struct NodeStatements;
pub type CounterPoint<'a> = statement_report::CounterPoint<'a, NodeStatements>;

impl CountedServer for NodeStatements {
    const ENGINE: EngineId = crate::ID;
    const SOURCE: &'static str = SOURCE;
    const SCOPE: MeasurementScope = MeasurementScope::Node;
    /// Every node writes.
    const HAS_ROLE: bool = false;
    type Statements = Work;
    /// The database and the node.
    type Owner<'a> = (&'a str, SharedResourceIdentity);
    type Costs = DocdbStatementMetrics;

    fn owner(sample: &StatementCounterSample) -> Result<Self::Owner<'_>> {
        let node = counter_member(&sample.identity).filter(|node| sample.member.as_ref() == Some(node));
        let database = sample.identity.qualifiers.get("database_oid");
        database
            .zip(node)
            .filter(|_| sample.scope == Self::SCOPE)
            .map(|(database, node)| (database.as_str(), node))
            .ok_or_else(|| CollectionStop::InvalidPage.error())
    }

    fn costs(totals: &[StatementCounter]) -> Option<DocdbStatementMetrics> {
        DocdbStatementMetrics::from_totals(totals)
    }

    fn is_text_of_another_user(context: &BTreeMap<String, String>) -> bool {
        is_of_another_user(context)
    }

    fn source_label(context: &NativeReadContext) -> Option<Message> {
        let SourcePartition::InstanceLocal { member: Some(node), .. } = &context.partition else { return None };
        Some(message!(
            "model.workload.source.ysql",
            scope = "node",
            node = node.native.id.as_str(),
            limited = "no",
            role = ""
        ))
    }
}

#[cfg(test)]
mod tests;
