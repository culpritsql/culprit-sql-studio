//! Original evidence and retained diagnostic scopes use the same engine registration.
use culprit_protocol::{CollectionTarget, DiagnosticInputIneligibility, QueryIdGeneration, SourcePartition};

impl NativeDiagnosticInputs for super::Portable {}

pub trait NativeDiagnosticInputs: Send + Sync {
    /// Whether the hours of this query history belong to one database, so that an incident can go on from one to the next.
    fn query_history_namespace(
        &self,
        _name: &str,
        _target: &CollectionTarget,
        _partition: &SourcePartition,
        _query_ids: &QueryIdGeneration,
    ) -> Result<(), DiagnosticInputIneligibility> {
        Err(DiagnosticInputIneligibility::UnsupportedSource)
    }

    fn database_failure_events(
        &self,
        _target: &CollectionTarget,
        _partition: &SourcePartition,
        _source: &str,
    ) -> Result<(), DiagnosticInputIneligibility> {
        Err(DiagnosticInputIneligibility::SharedOwnershipUnavailable)
    }
}

impl dyn NativeDiagnosticInputs {
    pub(crate) fn for_target<R>(
        target: &CollectionTarget,
        qualify: impl FnOnce(&dyn NativeDiagnosticInputs) -> R,
    ) -> R {
        super::registry::builtin().select(&target.engine(), |spec| qualify(spec.diagnostic_inputs()))
    }
}
