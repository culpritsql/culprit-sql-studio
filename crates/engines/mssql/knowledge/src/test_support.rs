//! Small SQL Server captures for the tests of this package and of those that publish its evidence.
#[cfg(test)]
pub mod activity;
pub mod backup_history;
pub mod counter_ratios;
pub mod cpu_pools;
#[cfg(test)]
pub mod database_followup;
pub mod elastic_pool;
#[cfg(test)]
pub mod host;
pub mod indexed_views;
pub mod log_rates;
pub mod long_request;
pub mod managed_instance;
pub mod memory_failures;
#[cfg(test)]
pub mod origin;
pub mod page_waits;
#[cfg(test)]
pub mod played;
pub mod process_cpu;
pub mod recorded;
pub mod request_memory;
#[cfg(test)]
pub mod saved;
pub mod statement;
pub mod storage;
pub mod task_space;
pub mod type_schema;
pub mod workers;

use culprit_model::{Digest, Engine, Roster, plan::DefinitionPayload};
#[cfg(test)]
use culprit_protocol::derived_diagnosis::explanation::IncidentExplanation;

/// Put the statement back as its producer sent it, before its values were hidden.
pub fn restore_raw_statement(payload: &mut DefinitionPayload, raw: &str) {
    let DefinitionPayload::Available { text, sha256, .. } = payload else {
        panic!("fixture requires an available statement")
    };
    assert_ne!(text.as_str(), raw, "fixture must exercise SQL redaction");
    *text = raw.into();
    *sha256 = Digest::sha256(raw.as_bytes());
}

/// What an explanation says of the cause, and after it what it says isn't known.
#[cfg(test)]
pub fn told(explanation: &IncidentExplanation) -> String {
    let known = explanation.claims.iter().map(|(_, said)| said);
    known.chain(&explanation.limitations).map(culprit_model::i18n::Message::render).collect::<Vec<_>>().join(" ")
}

/// SQL Server without any other engine beside it.
pub fn engine() -> Engine {
    Roster::new([&culprit_mssql_portable::PROFILE], &[&crate::ID]).unwrap().require(&crate::ID).unwrap()
}
