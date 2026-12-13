//! Portable SQLite policy. Opening a database file lives above this crate.

use culprit_model::EngineId;

pub mod advice_fragments;
#[cfg(feature = "native-profile")]
mod brief_rules;
mod dialect;
mod profile;
mod query_log;

#[cfg(feature = "native-profile")]
pub use brief_rules::BRIEF_RULES;
pub use dialect::GRAMMAR;
pub use profile::{PLAN_POLICY, PROFILE};

pub const ID: EngineId = EngineId::from_static("sqlite");

pub mod plan;
