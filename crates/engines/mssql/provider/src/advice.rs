//! Scripted and native checks for the declared ad-hoc plan-cache and Query Store advice reads.
use crate::{
    read::{ReadError, integer, text},
    value::Rec,
};
use culprit_model::workload::QueryFamily;
use culprit_mssql_knowledge::plan_cache::reads::advice::*;
use culprit_mssql_knowledge::plan_cache::reads::cached_statements::bind_hashes;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod native_tests;
