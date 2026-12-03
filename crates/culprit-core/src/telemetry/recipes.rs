//! Source providers own one registration catalog. Common scheduling never interprets engine identity as support.
use super::*;

pub const MAX_TELEMETRY_RECIPES: usize = 128;

/// A selected provider declares one bounded, unambiguous native source per selector and subject.
/// Empty means undeclared support and never authorizes a source from another provider's catalog.
pub fn recipe_catalog_is_valid(recipes: &[RecipeDescriptor]) -> bool {
    let mut ids = std::collections::BTreeSet::new();
    recipes.len() <= MAX_TELEMETRY_RECIPES
        && recipes.iter().enumerate().all(|(index, recipe)| {
            recipe.is_valid()
                && !matches!(recipe.selector, RecipeSelector::Collection(collection) if collection.is_local_output())
                && ids.insert(&recipe.id)
                && recipes[..index].iter().all(|before| {
                    before.selector != recipe.selector
                        || before.subjects.iter().all(|subject| !recipe.subjects.contains(subject))
                })
        })
}

impl CollectionBudget {
    /// Native profile envelopes and caller limits both apply; intersect every independently enforced dimension.
    pub fn intersection(&self, other: &Self) -> Self {
        Self {
            page_rows: self.page_rows.min(other.page_rows),
            max_snapshot_rows: self.max_snapshot_rows.min(other.max_snapshot_rows),
            page_bytes: self.page_bytes.min(other.page_bytes),
            total_bytes: self.total_bytes.min(other.total_bytes),
            max_sql_bytes: self.max_sql_bytes.min(other.max_sql_bytes),
            max_plan_bytes: self.max_plan_bytes.min(other.max_plan_bytes),
            max_pages: self.max_pages.min(other.max_pages),
            max_queries: self.max_queries.min(other.max_queries),
            statement_timeout_ms: self.statement_timeout_ms.min(other.statement_timeout_ms),
            total_timeout_ms: self.total_timeout_ms.min(other.total_timeout_ms),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
    fn admission_owner(&self) -> Option<crate::EngineId> {
        match self {
            Self::Mssql(_) => Some(crate::engines::admission_ids::MSSQL),
            Self::Blocking | Self::MaintenanceProgress | Self::CurrentRequestWork | Self::RecordedExecution => None,
        }
    }

    pub const fn allows_cost_receipt(self) -> bool {
        match self {
            Self::Blocking | Self::CurrentRequestWork => true,
            Self::MaintenanceProgress | Self::RecordedExecution => false,
            Self::Mssql(kind) => kind.allows_cost_receipt(),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
        self.is_valid() && request.selection.recipe_selector().as_ref() == Some(self)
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

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "resource", rename_all = "kebab-case")]
#[ts(export)]
pub enum RecipeSubject {
    Database,
    Shared(SharedResourceKind),
}

impl RecipeSubject {
    pub fn accepts(&self, subject: &CollectionSubject) -> bool {
        match (self, subject) {
            (Self::Database, CollectionSubject::Database) => true,
            (Self::Shared(expected), CollectionSubject::Shared { resource }) => *expected == resource.kind,
            _ => false,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum RecipeAdmission {
    /// Bounded rows, read-only SQL and a passing local fixture are not production work-cost qualification.
    Unqualified,
    /// Source-owned, versioned native safety policy. This is not measured CPU, grants or work-cost approval.
    BuiltinSafety(Box<BuiltinRecipeSafety>),
    /// Source-issued approval for one exact native context. Authentication and the selected source's pure
    /// native-cost verifier are mandatory; structural receipt/accounting validity never grants native admission.
    Measured(Box<RecipeCostReceipt>),
}

impl RecipeAdmission {
    pub fn matches_component(&self, component: &crate::ComponentVersion) -> bool {
        match self {
            Self::Unqualified => false,
            Self::BuiltinSafety(policy) => policy.is_valid() && policy.component == *component,
            Self::Measured(receipt) => receipt.is_valid() && receipt.component == *component,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum RecipePurpose {
    Baseline,
    Investigation,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct RecipeDescriptor {
    pub id: String,
    pub version: u32,
    pub purpose: RecipePurpose,
    pub selector: RecipeSelector,
    pub subjects: Vec<RecipeSubject>,
    /// The same source-owned clamp supplies native construction and this declared upper envelope.
    pub budget: CollectionBudget,
    /// An implementation declaration does not establish live product/version/permission availability.
    pub admission: RecipeAdmission,
}

impl RecipeDescriptor {
    pub fn is_valid(&self) -> bool {
        valid_key(&self.id)
            && self.version > 0
            && self.selector.is_valid()
            && !self.subjects.is_empty()
            && self.subjects.len() <= 8
            && self.subjects.iter().enumerate().all(|(index, subject)| !self.subjects[..index].contains(subject))
            && self.budget.validate().is_ok()
            && match &self.admission {
                RecipeAdmission::Unqualified => true,
                RecipeAdmission::BuiltinSafety(policy) => policy.matches_recipe(self),
                RecipeAdmission::Measured(receipt) => receipt.matches_recipe(self),
            }
    }

    pub fn accepts(&self, request: &CollectionRequest) -> bool {
        self.is_valid()
            && self.selector.matches(request)
            && self.subjects.iter().any(|subject| subject.accepts(&request.subject))
    }
}
