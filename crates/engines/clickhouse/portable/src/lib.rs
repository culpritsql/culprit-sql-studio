//! Portable ClickHouse profile and dialect.

mod brief_rules;
mod dialect;
mod profile;

pub use brief_rules::BRIEF_RULES;
pub use dialect::ClickHouse;
pub use profile::{PLAN_POLICY, PRIMARY_PRODUCT, PRODUCTS, PROFILE};

use culprit_model::EngineId;

pub const ID: EngineId = EngineId::from_static("clickhouse");

pub mod plan;
