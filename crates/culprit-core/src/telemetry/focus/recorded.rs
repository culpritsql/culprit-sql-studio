//! Ask a server for its own record of the one execution that a trouble happened to. The engine of the capture says which
//! rows name one, and what a request selects to read it.
use super::{
    CollectionDescription, Deserialize, DiagnosticEvidenceRef, Serialize, SourcePartition, TS, TelemetryStream,
};
use crate::{
    facts::EngineFact,
    telemetry::{
        CollectionSelection, DiagnosticOriginalCondition, DiagnosticPopulation, DiagnosticScope, DiagnosticSignal,
        DiagnosticSourceKind, ExportedRecord, FocusedRecipeKind, RecipeSelector, SnapshotDataset,
        diagnostics::selects_execution,
    },
};
use culprit_protocol::collection_selection::SelectionTarget;

const SELECTOR: RecipeSelector = RecipeSelector::Focused(FocusedRecipeKind::RecordedExecution);

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct RecordedExecutionFocus {
    pub parent: DiagnosticEvidenceRef,
    pub scope: DiagnosticScope,
    /// What the engine selects to read the record.
    pub lookup: Box<EngineFact>,
}

impl DiagnosticOriginalCondition {
    pub fn recorded_execution_selector(&self) -> Option<RecipeSelector> {
        matches!(self, Self::Engine(condition) if condition.has_execution_record()).then_some(SELECTOR)
    }
}

impl DiagnosticSignal {
    pub fn recorded_execution_selector(&self) -> Option<RecipeSelector> {
        match self {
            Self::OriginalObservation { condition, .. } => condition.recorded_execution_selector(),
            _ => None,
        }
    }
}

impl RecordedExecutionFocus {
    pub fn selector_for_scope(scope: &DiagnosticScope) -> Option<RecipeSelector> {
        let DiagnosticPopulation::Source { source: DiagnosticSourceKind::Engine(family), .. } = &scope.population
        else {
            return None;
        };
        (scope.is_valid()
            && scope.partition == SourcePartition::Target
            && family.names_executions(&scope.target, &scope.source))
        .then_some(SELECTOR)
    }

    pub fn from_record(
        source: &CollectionDescription,
        row: &ExportedRecord,
        parent: &DiagnosticEvidenceRef,
    ) -> Option<Self> {
        let DiagnosticOriginalCondition::Engine(condition) =
            DiagnosticOriginalCondition::from_record(source, &row.record)?
        else {
            return None;
        };
        if !condition.has_execution_record() {
            return None;
        }
        let actual =
            DiagnosticEvidenceRef::from_export(source, &parent.manifest_sha256, row, parent.row_ordinal).ok()?;
        if actual != *parent {
            return None;
        }
        let focus = Self {
            parent: parent.clone(),
            scope: source.diagnostic_scope().ok()?,
            lookup: Box::new(condition.execution_lookup(source, row.record.operational()?)?),
        };
        focus.is_valid().then_some(focus)
    }

    pub fn selector(&self) -> RecipeSelector {
        SELECTOR
    }

    #[cfg_attr(
        not(engine_answers = "every"),
        expect(unreachable_code, reason = "EngineFact is uninhabited in a host without native engines.")
    )]
    pub fn selection(&self) -> CollectionSelection {
        CollectionSelection::target_snapshot(SnapshotDataset::Operational, (*self.lookup).clone())
    }

    pub fn is_valid(&self) -> bool {
        self.parent.is_valid()
            && self.parent.stream == TelemetryStream::OperationalSamples
            && Self::selector_for_scope(&self.scope).is_some()
            && selects_execution(&self.lookup, &self.scope.target)
    }

    /// Whether a request for this target asks for the record of an execution in this scope.
    pub(crate) fn is_asked_in(scope: &DiagnosticScope, dataset: SnapshotDataset, target: &EngineFact) -> bool {
        dataset == SnapshotDataset::Operational
            && selects_execution(target, &scope.target)
            && Self::selector_for_scope(scope).is_some()
    }
}

impl EngineFact {
    pub(crate) fn is_recorded_execution_selection(&self, dataset: SnapshotDataset) -> bool {
        self.selection_recipe_kind(dataset) == Some(FocusedRecipeKind::RecordedExecution)
    }
}
