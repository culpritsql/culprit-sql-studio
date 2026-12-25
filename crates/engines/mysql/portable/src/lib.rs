//! Portable MySQL and MariaDB profile and dialect.

pub mod advice_fragments;
#[cfg(feature = "native-profile")]
mod brief_rules;
mod dialect;
mod profile;
#[cfg(feature = "native-profile")]
mod signal_rules;

#[cfg(feature = "native-profile")]
pub use brief_rules::{BRIEF_RULES, TOTAL_WAIT_METRICS};
pub use dialect::{Mysql, quote_string_literal};
pub use profile::{LOCK_WAIT_STATES, MARIADB_PRODUCT, PLAN_POLICY, PRIMARY_PRODUCT, PRODUCTS, PROFILE};
#[cfg(feature = "native-profile")]
pub use signal_rules::REQUIRED_FOREIGN_KEY_NOTE;

use culprit_model::EngineId;

pub const ID: EngineId = EngineId::from_static("mysql");

pub mod plan;
#[cfg(not(target_arch = "wasm32"))]
pub mod reports;
pub mod version;
