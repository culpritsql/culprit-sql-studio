//! The closed selection binds native targets and execution questions. Read owns the original approval.
use super::{
    CollectionRequest, CollectionSelection, DiagnosticSourceKind, NativeDataset, NativeSettingsContext,
    RecipeCostScope, RecipeSelector, RecordedExecutionFocus, SnapshotInput, SourceReadQuestion,
};
use culprit_model::EngineId;
use culprit_protocol::{CollectionBudget, ProfileSelection, RecipePurpose, source_observation::AcquisitionPolicy};

impl ProfileSelection for RecipeSelector {
    type Diagnostic = DiagnosticSourceKind;
    type Shared = <SourceReadQuestion as culprit_protocol::source_read::ReadQuestion>::SharedAuthority;

    fn validated_budget(request: &CollectionRequest) -> Option<&CollectionBudget> {
        request.validate().ok()?;
        Some(&request.budget)
    }

    fn accepts_native_selection(
        request: &CollectionRequest,
        purpose: RecipePurpose,
        scope: Option<&RecipeCostScope>,
    ) -> bool {
        match (&request.selection, purpose, scope) {
            (
                CollectionSelection::SourceRead { focus, execution },
                RecipePurpose::Investigation,
                Some(RecipeCostScope::NativeRead(scope)),
            ) => {
                execution.as_ref() == scope
                    && scope.accepts_question(focus.question)
                    && scope.matches_target(&focus.target)
            }
            (
                CollectionSelection::Snapshot { dataset, input: Some(SnapshotInput::Target(target)) },
                RecipePurpose::Investigation,
                Some(RecipeCostScope::RecordedExecution(scope)),
            ) if target.is_recorded_execution_selection(*dataset) => {
                RecordedExecutionFocus::is_asked_in(scope, *dataset, target)
            }
            (_, _, Some(RecipeCostScope::RecordedExecution(_))) => false,
            (CollectionSelection::Snapshot { dataset, input: Some(SnapshotInput::Target(target)) }, _, _)
                if target.is_recorded_execution_selection(*dataset) =>
            {
                false
            }
            (CollectionSelection::SourceRead { .. }, _, _)
            | (_, RecipePurpose::Investigation, Some(RecipeCostScope::NativeRead(_))) => false,
            _ => true,
        }
    }

    fn servers_have_role(engine: &EngineId) -> bool {
        <NativeDataset as AcquisitionPolicy<NativeSettingsContext>>::servers_have_role(engine)
    }
}

#[cfg(test)]
mod config_tests;
