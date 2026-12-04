//! Portable SQLite policy. Opening a database file lives above this crate.

use culprit_model::EngineId;

mod dialect;
mod profile;

pub use dialect::GRAMMAR;
pub use profile::{PLAN_POLICY, PROFILE};

pub static ID: EngineId = EngineId::from_static("sqlite");
