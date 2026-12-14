//! Register SQL Server's optimizer requests against its admitted index catalog.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_model::{
    Capability,
    finding::{Category, CheckInfo},
    t,
};
use culprit_mssql::optimizer_index_check::{DECLARATION, ID, OptimizerIndexes};

pub(crate) mod advisor;
pub(crate) mod candidates;

pub fn missing_index_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let crate::CheckEngines::Admitted(roster) = engines;
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.missing_index.info.title"),
        category: Category::Indexes,
        engines: roster.engines().filter(|owner| DECLARATION.applies(*owner)).map(|owner| owner.id()).collect(),
        requires: vec![Capability::MissingIndexes],
        description: t!("check.missing_index.info.description"),
    }
}

check!(
    MissingIndexCheck: missing_index_info,
    kit = run,
    evidence = &[Evidence::IndexCatalog, Evidence::Source(crate::source_id::MISSING_INDEXES)],
);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&OptimizerIndexes::bind(context.optimizer()?, context.source.server(), context.source.policies()))
}
