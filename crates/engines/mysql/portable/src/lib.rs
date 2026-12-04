//! Portable MySQL and MariaDB profile and dialect.

mod dialect;
mod profile;

pub use dialect::Mysql;
pub use profile::{MARIADB_PRODUCT, PLAN_POLICY, PRIMARY_PRODUCT, PRODUCTS, PROFILE};

use culprit_model::EngineId;

pub const ID: EngineId = EngineId::from_static("mysql");

pub mod plan;
