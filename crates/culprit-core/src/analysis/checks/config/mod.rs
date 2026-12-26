//! Database and server settings that commonly hurt performance or hide the data needed to diagnose it. Each engine judges
//! its own.

use crate::Finding;
use crate::analysis::checks::{context::CheckContext, own};
use culprit_model::Result;

#[cfg(test)]
use culprit_model::t;

pub(crate) mod kit;

#[cfg(test)]
mod tests;

check!(ConfigCheck: culprit_check_kit::settings::CONFIGURATION, kit = run);

pub(crate) fn run(context: &CheckContext<'_>) -> Result<Vec<Finding>> {
    let Some(check) = own::settings_check(context)? else { return Ok(Vec::new()) };
    context.evaluate(check.as_ref())
}
