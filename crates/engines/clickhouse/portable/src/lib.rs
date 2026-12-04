//! Portable ClickHouse profile and dialect.

mod dialect;
mod profile;

pub use dialect::ClickHouse;
pub use profile::{PLAN_POLICY, PRIMARY_PRODUCT, PRODUCTS, PROFILE};

use culprit_model::EngineId;

pub static ID: EngineId = EngineId::from_static("clickhouse");
