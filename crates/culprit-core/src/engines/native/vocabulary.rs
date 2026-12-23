//! Only registered native vocabulary can remain readable in a shared report.
use culprit_model::redact::ReplicaStatuses;

impl NativeSourceVocabulary for super::Portable {}

pub trait NativeSourceVocabulary: Send + Sync {
    /// The code and name of an error of a statement or a replica. Only the owner of the code knows its name.
    fn public_statement_error(&self, _profile: &culprit_model::Profile, _error: &str) -> Option<String> {
        None
    }

    /// A word of the engine that a finding can quote: an error's code, what its log waits for, a table's option.
    fn recognizes_word(&self, _word: &str) -> bool {
        false
    }

    /// Native read identifiers outside the portable coverage catalog.
    fn declares_native_source(&self, _source: &str) -> bool {
        false
    }

    fn replica_statuses(&self, _role: culprit_model::resources::ReplicaRole) -> ReplicaStatuses {
        ReplicaStatuses::default()
    }

    /// Only the registered counter schema establishes which key and native name may be shown together.
    fn declares_replication_counter(&self, _key: &str, _native_name: &str) -> bool {
        false
    }
}
