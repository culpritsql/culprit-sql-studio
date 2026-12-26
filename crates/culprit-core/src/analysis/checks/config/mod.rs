//! Database and server settings that commonly hurt performance or hide the data needed to diagnose it, per engine:
//! SQL Server (`mssql`), PostgreSQL (`postgres`), MySQL and MariaDB (`mysql`), and SQLite (`sqlite`).

use crate::Finding;
use crate::analysis::checks::{context::CheckContext, own};
use culprit_check_kit::Check;
use culprit_model::Result;

#[cfg(test)]
use culprit_model::t;

pub(crate) mod kit;

#[cfg(test)]
mod tests;

check!(ConfigCheck: culprit_check_kit::settings::CONFIGURATION, kit = run);

pub(crate) fn run(context: &CheckContext<'_>) -> Result<Vec<Finding>> {
    let Some(check) = bound(context)? else { return Ok(Vec::new()) };
    context.evaluate(check.as_ref())
}

fn bound<'s>(context: &CheckContext<'s>) -> Result<Option<Box<dyn Check + 's>>> {
    if let Some(check) = own::settings_check(context)? {
        return Ok(Some(check));
    }
    crate::native_spec(context.source.engine()).checks().configuration(context.source)
}
