//! Only registered native vocabulary can remain readable in a shared report.
use culprit_model::redact::ReplicaStatuses;

impl NativeSourceVocabulary for super::Portable {}

pub trait NativeSourceVocabulary: Send + Sync {
    /// Only the owner of the recorded code can rebuild its public name from the catalog.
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

    /// Only these fixed catalog reasons may be kept for this native source in a public snapshot.
    fn public_evidence_issues(&self, _source: &str) -> &'static [culprit_model::i18n::CatalogKey<'static>] {
        &[]
    }

    /// Only settings in a native, public measurement population may be shared.
    /// An owner without a settings source admits no user-supplied setting names.
    fn recognizes_public_setting(&self, _scope: &str, _name: &str) -> bool {
        false
    }

    fn replica_statuses(&self, _role: culprit_model::resources::ReplicaRole) -> ReplicaStatuses {
        ReplicaStatuses::default()
    }

    /// Only the registered counter schema establishes which key and native name may be shown together.
    fn declares_replication_counter(&self, _key: &str, _native_name: &str) -> bool {
        false
    }

    fn withholds_replication_topology_source(&self, _source: &str) -> bool {
        false
    }
}
