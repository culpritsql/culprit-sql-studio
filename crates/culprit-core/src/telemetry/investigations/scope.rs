//! The registered selector identifies recorded executions. Scope comparison needs a fully bound original.
use crate::telemetry::{
    CollectionDescription, DiagnosticScope, DiagnosticSourceKind, RecipeSelector, RecordedExecutionFocus,
    SnapshotDataset, SourceObservation, SourceReadQuestion,
};
use culprit_protocol::CollectionTarget;

pub type RecipeCostScope = culprit_protocol::recipes::RecipeCostScope<
    DiagnosticSourceKind,
    <SourceReadQuestion as culprit_protocol::source_read::ReadQuestion>::SharedAuthority,
>;

impl culprit_protocol::recipes::RecipeDiagnostic for DiagnosticSourceKind {
    type Selector = RecipeSelector;

    fn recorded_selector(original: &DiagnosticScope) -> Option<RecipeSelector> {
        RecordedExecutionFocus::selector_for_scope(original)
    }
}

impl CollectionDescription {
    /// Compare the authority source, not a different source's cost-counter payload or later result dataset.
    pub fn matches_recipe_scope(&self, scope: &RecipeCostScope) -> bool {
        if !scope.is_valid() || !self.partition_is_consistent() {
            return false;
        }
        match scope {
            RecipeCostScope::Activity(expected) | RecipeCostScope::RecordedExecution(expected) => {
                self.diagnostic_scope().is_ok_and(|current| current.same_scope(expected))
            }
            RecipeCostScope::NativeRead(expected) => {
                self.source_read_context().is_ok_and(|context| expected.matches_context(&context))
            }
            RecipeCostScope::SharedResource { target, partition, source: expected } => {
                self.target == CollectionTarget::Shared(target.clone())
                    && self.partition == *partition
                    && self.source == *expected
                    && matches!(
                        &self.observation,
                        SourceObservation::Snapshot { snapshot, header: None, scope: None }
                            if snapshot.is_valid() && snapshot.dataset == SnapshotDataset::Operational
                    )
            }
        }
    }
}
