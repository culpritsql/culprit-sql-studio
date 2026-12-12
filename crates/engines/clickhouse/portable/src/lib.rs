//! Portable ClickHouse profile and dialect.

pub mod advice_fragments;
#[cfg(feature = "native-profile")]
mod brief_rules;
mod dialect;
mod profile;

#[cfg(feature = "native-profile")]
pub use brief_rules::BRIEF_RULES;
pub use dialect::ClickHouse;
pub use profile::{PLAN_POLICY, PRIMARY_PRODUCT, PRODUCTS, PROFILE};

use culprit_model::EngineId;

pub const ID: EngineId = EngineId::from_static("clickhouse");

pub mod plan;
