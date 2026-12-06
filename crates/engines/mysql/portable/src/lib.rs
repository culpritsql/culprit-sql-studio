//! Portable MySQL and MariaDB profile and dialect.

mod dialect;
mod profile;
#[cfg(feature = "native-profile")]
mod signal_rules;

pub use dialect::Mysql;
pub use profile::{MARIADB_PRODUCT, PLAN_POLICY, PRIMARY_PRODUCT, PRODUCTS, PROFILE};
#[cfg(feature = "native-profile")]
pub use signal_rules::{REQUIRED_FOREIGN_KEY_NOTE, SIGNAL_RULES};

use culprit_model::EngineId;

pub const ID: EngineId = EngineId::from_static("mysql");

pub mod plan;
