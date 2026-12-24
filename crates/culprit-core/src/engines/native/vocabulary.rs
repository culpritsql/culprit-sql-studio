//! Only registered native vocabulary can remain readable in a shared report.

impl NativeSourceVocabulary for super::Portable {}

pub trait NativeSourceVocabulary: Send + Sync {
    /// The code and name of an error of a statement or a replica. Only the owner of the code knows its name.
    fn public_statement_error(&self, _profile: &culprit_model::Profile, _error: &str) -> Option<String> {
        None
    }
}
