//! Guarded ordinary configuration uses the existing SHOW/global context/pager owners.
#[cfg(test)]
use super::*;
#[cfg(test)]
use crate::native::metadata;
#[cfg(test)]
use culprit_mysql_knowledge::reads::capture::settings_profile::bounded_budget;
pub(super) use culprit_mysql_knowledge::reads::capture::settings_profile::verify_metadata;
#[cfg(test)]
mod tests;
