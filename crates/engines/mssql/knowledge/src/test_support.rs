//! Small SQL Server captures for the tests of this package and of those that publish its evidence.
#[cfg(test)]
pub mod activity;
pub mod counter_ratios;
pub mod cpu_pools;
#[cfg(test)]
pub mod database_followup;
pub mod indexed_views;
pub mod log_rates;
pub mod managed_instance;
pub mod memory_failures;
#[cfg(test)]
pub mod origin;
pub mod page_waits;
pub mod process_cpu;
pub mod request_memory;
pub mod type_schema;
pub mod workers;

use culprit_model::{Digest, Engine, Roster, plan::DefinitionPayload};

/// Put the statement back as its producer sent it, before its values were hidden.
pub fn restore_raw_statement(payload: &mut DefinitionPayload, raw: &str) {
    let DefinitionPayload::Available { text, sha256, .. } = payload else {
        panic!("fixture requires an available statement")
    };
    assert_ne!(text.as_str(), raw, "fixture must exercise SQL redaction");
    *text = raw.into();
    *sha256 = Digest::sha256(raw.as_bytes());
}

/// SQL Server without any other engine beside it.
pub fn engine() -> Engine {
    Roster::new([&culprit_mssql_portable::PROFILE], &[&crate::ID]).unwrap().require(&crate::ID).unwrap()
}
