//! Register SQL Server's optimizer requests against its admitted index catalog.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;

use culprit_mssql::optimizer_index_check::{DECLARATION, OptimizerIndexes};

pub(crate) mod advisor;
pub(crate) mod candidates;

check!(
    MissingIndexCheck: DECLARATION,
    kit = run,
    evidence = &[Evidence::IndexCatalog, Evidence::Source(crate::source_id::MISSING_INDEXES)],
);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&OptimizerIndexes::bind(context.optimizer()?, context.source.server(), context.source.policies()))
}
