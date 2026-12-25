//! Original evidence and retained diagnostic scopes use the same engine registration.
use crate::telemetry::{CollectionDescription, DiagnosticOriginalCondition, DiagnosticScope, DiagnosticSourceKind};
use culprit_model::MeasurementScope;
use culprit_protocol::{CollectionTarget, DiagnosticInputIneligibility, NativeReadContext, SourcePartition};

pub type QualifiedDiagnosticInput = Result<(DiagnosticSourceKind, MeasurementScope), DiagnosticInputIneligibility>;

impl NativeDiagnosticInputs for super::Portable {}

pub trait NativeDiagnosticInputs: Send + Sync {
    /// A named original belongs exclusively to its owner, even when other engines admit the same dataset.
    fn reserves_source(&self, _source: &str) -> bool {
        false
    }

    /// None means this engine does not claim the snapshot. A claimed but incomplete
    /// source keeps its specific refusal until the common header validation is done.
    fn snapshot(&self, _source: &CollectionDescription) -> Option<QualifiedDiagnosticInput> {
        None
    }

    fn query_history_owner(
        &self,
        _name: &str,
        _target: &CollectionTarget,
        _partition: &SourcePartition,
        _owner: Option<&NativeReadContext>,
    ) -> Result<(), DiagnosticInputIneligibility> {
        Err(DiagnosticInputIneligibility::UnsupportedSource)
    }

    /// Whether an incident can go on from one hour of this query history to the next.
    fn query_history_namespace(
        &self,
        _name: &str,
        _target: &CollectionTarget,
        _partition: &SourcePartition,
    ) -> Result<(), DiagnosticInputIneligibility> {
        Err(DiagnosticInputIneligibility::UnsupportedSource)
    }

    /// Requalify a retained native condition before comparing it with the saved source and measurement.
    fn replay(&self, _condition: &DiagnosticOriginalCondition, _scope: &DiagnosticScope) -> QualifiedDiagnosticInput {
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
    pub(crate) fn permits_source(engine: &culprit_model::EngineId, source: &str) -> bool {
        super::registry::builtin()
            .claimant(|spec| spec.diagnostic_inputs().reserves_source(source))
            .is_ok_and(|owner| owner.is_none_or(|owner| owner.id() == engine))
    }

    pub(crate) fn for_target<R>(
        target: &CollectionTarget,
        qualify: impl FnOnce(&dyn NativeDiagnosticInputs) -> R,
    ) -> R {
        super::registry::builtin().select(&target.engine(), |spec| qualify(spec.diagnostic_inputs()))
    }
}
