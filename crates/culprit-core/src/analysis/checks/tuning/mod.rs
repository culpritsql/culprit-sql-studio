//! What the engine already knows: SQL Server's own tuning recommendations, forced plans that stopped applying, and
//! statements the application sends with literals baked in (so each is compiled and tracked on its own).

pub(crate) mod query_family;
pub(crate) mod scope;

pub(crate) use scope::plan_workload;

pub(crate) use crate::analysis::checks::mssql::tuning_advice::TuningAdviceCheck;
pub(crate) use query_family::QueryFamilyCheck;

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[super::BuiltinCheck] = &[&TuningAdviceCheck, &QueryFamilyCheck];
