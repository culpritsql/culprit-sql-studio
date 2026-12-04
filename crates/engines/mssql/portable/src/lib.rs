//! Portable SQL Server policy. Native reads and connection setup live above this crate.

use culprit_model::{EngineId, EngineOwners, OwnerVisitor, OwnerWalkResult};

mod dialect;
pub mod plan;
mod profile;

pub use dialect::{GRAMMAR, filter_grammar, mssql_statement_keywords, mssql_statistics_target_for_readings};
pub use profile::{PLAN_POLICY, PRIMARY_PRODUCT, PROFILE};

pub const ID: EngineId = EngineId::from_static("mssql");
