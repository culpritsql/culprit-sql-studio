//! Source providers own one registration catalog. Common scheduling never interprets engine identity as support.
#[cfg(test)]
export_bindings!(FocusedRecipeKind, RecipeSelector,);

use super::{CollectionRequest, Deserialize, Serialize, SourceReadQuestion, TS, TelemetryCollection};
use super::{CollectionSelection, RecordedExecutionFocus, SnapshotInput};
use super::{ReadWorkMetrics, RecipeCostScope};
use crate::telemetry::valid_key;

use culprit_mssql_portable::capture::MssqlFocusedRecipeKind;
use culprit_protocol::recipes::RecipeSelection;
use culprit_protocol::{CollectionSubject, RecipePurpose};

pub type RecipeCostReceipt =
    culprit_protocol::recipes::RecipeCostReceipt<RecipeSelector, RecipeCostScope, ReadWorkMetrics>;
pub type RecipeAdmission = culprit_protocol::recipes::RecipeAdmission<RecipeSelector, RecipeCostScope, ReadWorkMetrics>;
pub type RecipeDescriptor =
    culprit_protocol::recipes::RecipeDescriptor<RecipeSelector, RecipeCostScope, ReadWorkMetrics>;
pub type BuiltinRecipeSafety = culprit_protocol::recipes::BuiltinRecipeSafety<RecipeSelector>;
pub type RecipeExecutionAdmission =
    culprit_protocol::recipes::RecipeExecutionAdmission<RecipeSelector, RecipeCostScope, ReadWorkMetrics>;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum FocusedRecipeKind {
    Blocking,
    MaintenanceProgress,
    CurrentRequestWork,
    RecordedExecution,
    #[serde(untagged)]
    Mssql(MssqlFocusedRecipeKind),
}

impl FocusedRecipeKind {
    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        match self {
            Self::Mssql(_) => Some(crate::engines::admission_ids::MSSQL),
            Self::Blocking | Self::MaintenanceProgress | Self::CurrentRequestWork | Self::RecordedExecution => None,
        }
    }

    pub const fn allows_cost_receipt(self) -> bool {
        match self {
            Self::Blocking | Self::CurrentRequestWork => true,
            Self::MaintenanceProgress | Self::RecordedExecution => false,
            Self::Mssql(kind) => culprit_mssql::focused_recipe::rules(kind).cost_receipt,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
pub enum RecipeSelector {
    Collection(TelemetryCollection),
    Focused(FocusedRecipeKind),
    Source {
        collection: TelemetryCollection,
        #[ts(type = "string")]
        source: std::borrow::Cow<'static, str>,
    },
}

#[cfg(test)]
mod tests;

impl RecipeSelector {
    pub const fn source(collection: TelemetryCollection, source: &'static str) -> Self {
        Self::Source { collection, source: std::borrow::Cow::Borrowed(source) }
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::Collection(_) | Self::Focused(_) => true,
            Self::Source { collection, source } => !collection.is_local_output() && valid_key(source),
        }
    }

    pub fn matches(&self, request: &CollectionRequest) -> bool {
        self.is_valid() && Self::for_selection(&request.selection).as_ref() == Some(self)
    }

    fn for_selection(selection: &CollectionSelection) -> Option<Self> {
        match selection {
            CollectionSelection::Activity { focus: Some(_), .. } => Some(Self::Focused(FocusedRecipeKind::Blocking)),
            CollectionSelection::SourceRead { focus, .. } => Some(focus.question.selector()),
            CollectionSelection::Snapshot { dataset, input: Some(input) } => match input {
                SnapshotInput::Source(source) => {
                    let collection = TelemetryCollection::Snapshot(*dataset);
                    (!SourceReadQuestion::reserves_source(collection, source))
                        .then(|| Self::Source { collection, source: std::borrow::Cow::Owned(source.clone()) })
                }
                SnapshotInput::Target(target) => target.selection_recipe_kind(*dataset).map(Self::Focused),
                SnapshotInput::After(_) => Some(Self::Collection(selection.collection())),
                SnapshotInput::Focused { focus, partition } => {
                    super::FocusedSnapshot::bind(*dataset, focus, partition.as_ref())
                        .map(|selection| Self::Focused(selection.recipe()))
                }
            },
            _ => Some(Self::Collection(selection.collection())),
        }
    }

    /// Collections a resource can advertise before an authenticated diagnostic focus exists.
    pub fn discoverable_collection(&self) -> Option<TelemetryCollection> {
        match self {
            Self::Collection(collection) => Some(*collection),
            Self::Source { collection, source } if !SourceReadQuestion::reserves_source(*collection, source) => {
                Some(*collection)
            }
            Self::Focused(_) | Self::Source { .. } => None,
        }
    }
}

impl RecipeSelection for RecipeSelector {
    type Request = CollectionRequest;
    type Scope = RecipeCostScope;
    type Work = ReadWorkMetrics;

    fn valid_selector(&self) -> bool {
        self.is_valid()
    }

    fn is_local_output(&self) -> bool {
        matches!(self, Self::Collection(collection) if collection.is_local_output())
    }

    fn selected_subject<'a>(&self, request: &'a CollectionRequest) -> Option<&'a CollectionSubject> {
        self.matches(request).then_some(&request.subject)
    }

    fn permits_policy(&self, purpose: RecipePurpose) -> bool {
        match purpose {
            RecipePurpose::Baseline => matches!(self, Self::Collection(collection) if !collection.is_local_output()),
            RecipePurpose::Investigation => {
                !matches!(self, Self::Collection(_))
                    || SourceReadQuestion::all().any(|question| question.selector() == *self)
            }
        }
    }

    fn accepts_execution(&self, scope: &RecipeCostScope) -> bool {
        scope.is_valid()
            && match scope {
                RecipeCostScope::RecordedExecution(original) => {
                    RecordedExecutionFocus::selector_for_scope(original).as_ref() == Some(self)
                }
                _ if scope.native_epoch().is_none() || !scope.partition().is_qualified() => false,
                RecipeCostScope::Activity(_) => !matches!(self, Self::Collection(_)),
                RecipeCostScope::SharedResource { .. } => self.permits_shared_execution(),
                RecipeCostScope::NativeRead(execution) => self.matches_execution(execution),
            }
    }

    fn measured_subject(&self, purpose: RecipePurpose, scope: &RecipeCostScope) -> Option<CollectionSubject> {
        if !scope.is_valid() || scope.native_epoch().is_none() || !scope.partition().is_qualified() {
            return None;
        }
        let accepted = match (purpose, scope) {
            (RecipePurpose::Baseline, RecipeCostScope::NativeRead(_) | RecipeCostScope::SharedResource { .. }) => {
                self.permits_policy(purpose)
            }
            (RecipePurpose::Baseline, _) => false,
            (RecipePurpose::Investigation, RecipeCostScope::NativeRead(execution)) => self.matches_execution(execution),
            (RecipePurpose::Investigation, _) => matches!(self,Self::Focused(kind) if kind.allows_cost_receipt()),
        };
        accepted.then(|| scope.subject())
    }
}

impl RecipeSelector {
    fn matches_execution(&self, execution: &super::SourceReadExecutionScope) -> bool {
        SourceReadQuestion::all().any(|question| question.selector() == *self && execution.accepts_question(question))
    }

    pub(super) fn permits_shared_execution(&self) -> bool {
        matches!(self, Self::Focused(FocusedRecipeKind::Mssql(kind)) if culprit_mssql::focused_recipe::rules(*kind).shared_execution)
    }
}
