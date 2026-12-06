//! Source-owned safety admission is not a claim of measured database work or portable cost.
use super::{
    CollectionBudget, CollectionDescription, CollectionStop, CollectionTarget, Deserialize, DiagnosticEvidenceRef,
    DiagnosticScope, FocusedRecipeKind, RecipeAdmission, RecipeCostReceipt, RecipeCostScope, RecipeDescriptor,
    RecipePurpose, RecipeSelector, Result, Serialize, SourceReadExecutionScope, SourceReadQuestion, TS, digest,
    valid_digest,
};
use crate::telemetry::valid_key;

/// Bind the compiled statements, resolved drivers and fixed server settings to a recipe. Group lengths and field lengths
/// are encoded independently, so changing a boundary between two inputs changes the fingerprint.
pub fn declared_read_fingerprint(
    drivers: &[(&str, &str)],
    settings: &[(&str, &str)],
    statements: impl IntoIterator<Item = &'static str>,
) -> String {
    let mut bytes = b"culprit-declared-read-v2".to_vec();
    for pairs in [drivers, settings] {
        bytes.extend_from_slice(&(pairs.len() as u64).to_be_bytes());
        for (name, value) in pairs {
            append_fingerprint_field(&mut bytes, name);
            append_fingerprint_field(&mut bytes, value);
        }
    }
    for statement in statements {
        append_fingerprint_field(&mut bytes, statement);
    }
    digest(&bytes)
}

fn append_fingerprint_field(bytes: &mut Vec<u8>, field: &str) {
    bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
    bytes.extend_from_slice(field.as_bytes());
}

/// Structural policy identity only. The selected trusted registration must compare the exact source policy;
/// deserializing these fields, choosing a small budget or recognizing a provider name grants no admission.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct BuiltinRecipeSafety {
    pub id: String,
    pub version: u32,
    pub recipe_id: String,
    pub recipe_version: u32,
    pub purpose: RecipePurpose,
    pub selector: RecipeSelector,
    pub component: crate::ComponentVersion,
    pub templates_sha256: String,
    pub budget: CollectionBudget,
}
impl BuiltinRecipeSafety {
    /// The exact compiled template fingerprint binds a built-in reader even when its build has no Git revision.
    /// Target-bound measured receipts retain their separate, stricter component requirement.
    pub fn component_is_valid(component: &crate::ComponentVersion) -> bool {
        valid_key(&component.component)
            && component.version.as_deref().is_some_and(valid_key)
            && component.revision.as_deref().is_none_or(valid_key)
    }
    pub fn is_valid(&self) -> bool {
        valid_key(&self.id)
            && self.version > 0
            && valid_key(&self.recipe_id)
            && self.recipe_version > 0
            && Self::component_is_valid(&self.component)
            && valid_digest(&self.templates_sha256)
            && self.selector.is_valid()
            && self.budget.validate().is_ok()
            && match self.purpose {
                RecipePurpose::Baseline => {
                    matches!(&self.selector, RecipeSelector::Collection(collection)
                    if !collection.is_local_output())
                }
                RecipePurpose::Investigation => {
                    !matches!(&self.selector, RecipeSelector::Collection(_))
                        || SourceReadQuestion::all().any(|question| question.selector() == self.selector)
                }
            }
    }
    /// Structural scope matching only; the selected source verifier still owns policy authority.
    pub(super) fn matches_execution_scope(&self, scope: &RecipeCostScope) -> bool {
        self.is_valid()
            && self.purpose == RecipePurpose::Investigation
            && scope.is_valid()
            && match scope {
                RecipeCostScope::RecordedExecution(original) => {
                    original.recorded_execution_selector().as_ref() == Some(&self.selector)
                }
                _ if scope.native_epoch().is_none() || !scope.partition().is_qualified() => false,
                RecipeCostScope::Activity(_) => !matches!(&self.selector, RecipeSelector::Collection(_)),
                RecipeCostScope::SharedResource { .. } => self.selector.permits_shared_execution(),
                RecipeCostScope::NativeRead(execution) => SourceReadQuestion::all()
                    .any(|question| question.selector() == self.selector && execution.accepts_question(question)),
            }
    }
    pub fn matches_recipe(&self, recipe: &RecipeDescriptor) -> bool {
        self.is_valid()
            && self.recipe_id == recipe.id
            && self.recipe_version == recipe.version
            && self.purpose == recipe.purpose
            && self.selector == recipe.selector
            && self.budget == recipe.budget
    }

    /// Authorize exactly the policy published by the selected registration.
    pub fn matches_registered_recipe(&self, recipe: &RecipeDescriptor) -> bool {
        self.matches_recipe(recipe)
            && matches!(&recipe.admission, RecipeAdmission::BuiltinSafety(expected) if expected.as_ref() == self)
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        serde_json::to_vec(&("builtin-recipe-safety-v1", self))
            .map(|bytes| digest(&bytes))
            .map_err(|_| crate::locate_error!(CollectionStop::InvalidPage.error()))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BuiltinRecipeSafety, CollectionBudget, CollectionDescription, CollectionStop, CollectionTarget, Deserialize,
        DiagnosticEvidenceRef, DiagnosticScope, FocusedRecipeKind, RecipeAdmission, RecipeCostReceipt, RecipeCostScope,
        RecipeDescriptor, RecipeExecutionAdmission, RecipePurpose, RecipeSelector, Result, Serialize,
        SourceReadExecutionScope, SourceReadQuestion, TS, append_fingerprint_field, declared_read_fingerprint, digest,
        valid_digest,
    };

    #[test]
    fn declared_fingerprint_binds_driver_versions_settings_and_statement_boundaries() {
        let drivers = [("driver", "1.0")];
        let settings = [("readonly", "1")];
        let statements = ["select 1", "select 2"];
        let hash = declared_read_fingerprint(&drivers, &settings, statements);
        assert_ne!(hash, declared_read_fingerprint(&[("driver", "1.1")], &settings, statements));
        assert_ne!(hash, declared_read_fingerprint(&drivers, &[("readonly", "0")], statements));
        assert_ne!(hash, declared_read_fingerprint(&[drivers[0], settings[0]], &[], statements));
        assert_ne!(hash, declared_read_fingerprint(&drivers, &settings, ["select 2", "select 1"]));
        assert_ne!(hash, declared_read_fingerprint(&drivers, &settings, ["select 1select 2"]));
        assert_ne!(hash, declared_read_fingerprint(&drivers, &settings, ["select 1", "select 2", ""]));
    }
}

/// Native measurements and built-in safety are deliberately different authorities. A built-in question carries
/// its exact authenticated ORIGINAL scope; its policy does not contain or invent a portable native epoch.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum RecipeExecutionAdmission {
    Measured { receipt: Box<RecipeCostReceipt> },
    BuiltinSafety { policy: Box<BuiltinRecipeSafety>, scope: Box<RecipeCostScope>, budget: CollectionBudget },
}
impl From<RecipeCostReceipt> for RecipeExecutionAdmission {
    fn from(receipt: RecipeCostReceipt) -> Self {
        Self::Measured { receipt: Box::new(receipt) }
    }
}
impl RecipeExecutionAdmission {
    pub fn for_recipe(
        recipe: &RecipeDescriptor,
        original: &DiagnosticScope,
        caller: &CollectionBudget,
    ) -> Result<Self> {
        let scope = if original.recorded_execution_selector().as_ref() == Some(&recipe.selector) {
            RecipeCostScope::RecordedExecution(original.clone())
        } else {
            RecipeCostScope::Activity(original.clone())
        };
        Self::for_scope(recipe, scope, caller)
    }
    pub fn for_source_read(
        recipe: &RecipeDescriptor,
        execution: &SourceReadExecutionScope,
        caller: &CollectionBudget,
    ) -> Result<Self> {
        Self::for_scope(recipe, RecipeCostScope::NativeRead(execution.clone()), caller)
    }
    pub fn for_shared(
        recipe: &RecipeDescriptor,
        owner: &CollectionDescription,
        caller: &CollectionBudget,
    ) -> Result<Self> {
        let CollectionTarget::Shared(target) = &owner.target else {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        };
        let scope = RecipeCostScope::SharedResource {
            target: target.clone(),
            partition: owner.partition.clone(),
            source: owner.source.clone(),
        };
        Self::for_scope(recipe, scope, caller)
    }
    fn for_scope(recipe: &RecipeDescriptor, scope: RecipeCostScope, caller: &CollectionBudget) -> Result<Self> {
        let value = match &recipe.admission {
            RecipeAdmission::Measured(receipt) => Self::from(receipt.as_ref().clone()),
            RecipeAdmission::BuiltinSafety(policy)
                if policy.matches_recipe(recipe) && policy.purpose == RecipePurpose::Investigation =>
            {
                Self::BuiltinSafety {
                    policy: policy.clone(),
                    scope: Box::new(scope),
                    budget: policy.budget.intersection(caller),
                }
            }
            _ => return Err(crate::locate_error!(CollectionStop::InvalidPage.error())),
        };
        if !value.is_valid() || value.budget().intersection(caller) != *value.budget() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(value)
    }
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Measured { receipt } => receipt.is_valid(),
            Self::BuiltinSafety { policy, scope, budget } => {
                policy.is_valid()
                    && budget.validate().is_ok()
                    && budget.intersection(&policy.budget) == *budget
                    && policy.matches_execution_scope(scope)
            }
        }
    }
    pub fn matches_recipe(&self, recipe: &RecipeDescriptor) -> bool {
        match (self, &recipe.admission) {
            (Self::Measured { receipt }, RecipeAdmission::Measured(selected)) => {
                receipt.matches_recipe(recipe)
                    && receipt.key().is_ok_and(|key| selected.key().is_ok_and(|selected| key == selected))
            }
            (Self::BuiltinSafety { policy, .. }, RecipeAdmission::BuiltinSafety(selected)) => {
                policy == selected && policy.matches_recipe(recipe)
            }
            _ => false,
        }
    }
    pub fn measured(&self) -> Option<&RecipeCostReceipt> {
        match self {
            Self::Measured { receipt } => Some(receipt),
            Self::BuiltinSafety { .. } => None,
        }
    }
    pub fn measured_mut(&mut self) -> Option<&mut RecipeCostReceipt> {
        match self {
            Self::Measured { receipt } => Some(receipt),
            Self::BuiltinSafety { .. } => None,
        }
    }
    pub fn scope(&self) -> &RecipeCostScope {
        match self {
            Self::Measured { receipt } => &receipt.scope,
            Self::BuiltinSafety { scope, .. } => scope,
        }
    }
    pub fn component(&self) -> &crate::ComponentVersion {
        match self {
            Self::Measured { receipt } => &receipt.component,
            Self::BuiltinSafety { policy, .. } => &policy.component,
        }
    }
    pub fn budget(&self) -> &CollectionBudget {
        match self {
            Self::Measured { receipt } => &receipt.tested_budget,
            Self::BuiltinSafety { budget, .. } => budget,
        }
    }
    pub fn purpose(&self) -> RecipePurpose {
        match self {
            Self::Measured { receipt } => receipt.purpose,
            Self::BuiltinSafety { policy, .. } => policy.purpose,
        }
    }
    pub fn selector(&self) -> RecipeSelector {
        match self {
            Self::Measured { receipt } => receipt.selector.clone(),
            Self::BuiltinSafety { policy, .. } => policy.selector.clone(),
        }
    }
    pub fn recipe_id(&self) -> &str {
        match self {
            Self::Measured { receipt } => &receipt.recipe_id,
            Self::BuiltinSafety { policy, .. } => &policy.recipe_id,
        }
    }
    pub fn recipe_version(&self) -> u32 {
        match self {
            Self::Measured { receipt } => receipt.recipe_version,
            Self::BuiltinSafety { policy, .. } => policy.recipe_version,
        }
    }
    pub fn cost_evidence(&self) -> Option<&DiagnosticEvidenceRef> {
        self.measured().map(|receipt| &receipt.evidence)
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        match self {
            Self::Measured { receipt } => receipt.key(),
            Self::BuiltinSafety { .. } => serde_json::to_vec(&("builtin-execution-admission-v1", self))
                .map(|bytes| digest(&bytes))
                .map_err(|_| crate::locate_error!(CollectionStop::InvalidPage.error())),
        }
    }
}

impl RecipeSelector {
    pub(super) fn permits_shared_execution(&self) -> bool {
        matches!(self, Self::Focused(FocusedRecipeKind::Mssql(kind)) if kind.permits_shared_execution())
    }
}
