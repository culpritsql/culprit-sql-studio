//! Register SQL Server's optimizer requests against its admitted index catalog.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;

use culprit_mssql::optimizer_index_check::{DECLARATION, OptimizerIndexes};

pub(crate) mod advisor;
pub(crate) mod candidates;

check!(MissingIndexCheck: DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&OptimizerIndexes::bind(context.optimizer()?, context.source.server(), context.source.policies()))
}
