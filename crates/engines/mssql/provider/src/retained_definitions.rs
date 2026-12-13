pub(crate) use culprit_mssql_knowledge::plan_cache::reads::retained_definitions::*;

#[cfg(test)]
use crate::{actual::retained, cached_statements};
#[cfg(test)]
use culprit_model::{Result, plan::DefinitionPayload};
#[cfg(test)]
use culprit_protocol::CollectionBudget;
#[cfg(test)]
pub(crate) fn select_sql(layout: &Layout) -> String {
    select_projection(layout, cached_statements::acquisition_frame::Projection::Statement, false)
}

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) mod fixture;

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
pub(crate) mod diagnostics;
