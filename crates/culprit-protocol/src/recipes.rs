//! Structural admission for declared reads, independent of drivers and native owners.
//! A valid descriptor is a prerequisite. Only the selected provider can authenticate its proof.
use crate::{CollectionBudget, CollectionSubject, RecipePurpose, valid_key};
use culprit_model::{coverage::Source, error::DeclaredRight, identity::SharedResourceKind};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod approval;
mod asked;
mod cost;
mod execution;
mod read_use;
mod scope;
#[cfg(test)]
mod tests;
pub use approval::BuiltinRecipeSafety;
pub use asked::{
    Asks, CaseReads, First, Opener, OwnCase, OwnTrigger, Questions, RegisteredRead, SentByRead, SharedTrigger, Trigger,
};
pub use cost::RecipeCostReceipt;
pub use execution::RecipeExecutionAdmission;
pub use read_use::{ReadUse, WhenBusy};
pub use scope::{RecipeCostScope, RecipeDiagnostic};

/// What an engine declares about its reads. A host registers it with the provider.
#[derive(Clone, Copy)]
pub struct DeclaredReads {
    /// Every source that a scan reads.
    pub sources: &'static [Source],
    /// What the login needs for the read with this recipe ID. A refusal names it. A read that any login may make needs
    /// nothing.
    pub rights: fn(recipe: &str) -> &'static [DeclaredRight],
    /// Which reads a case asks for, and why it doesn't ask for the others.
    pub questions: Questions,
}

/// What the login needs for the read with this recipe ID, from the ID and the rights of each of the engine's reads. For
/// an unknown read nobody declared anything.
pub fn rights_among(
    mut reads: impl Iterator<Item = (&'static str, &'static [DeclaredRight])>,
    recipe: &str,
) -> &'static [DeclaredRight] {
    reads.find(|(id, _)| *id == recipe).map_or(&[], |(_, rights)| rights)
}

/// The host binds a declared question to a requested target, its native execution scope and accounting.
/// A selector cannot supply a different kind of receipt from the one its registration validates.
pub trait RecipeSelection: Clone + PartialEq + Serialize {
    type Request;
    type Scope: Clone + PartialEq + Serialize;
    type Work: RecipeAccounting + Clone + PartialEq + Serialize;

    fn valid_selector(&self) -> bool;
    fn is_local_output(&self) -> bool;
    fn selected_subject<'a>(&self, request: &'a Self::Request) -> Option<&'a CollectionSubject>;
    fn permits_policy(&self, purpose: RecipePurpose) -> bool;
    fn accepts_execution(&self, scope: &Self::Scope) -> bool;
    fn measured_subject(&self, purpose: RecipePurpose, scope: &Self::Scope) -> Option<CollectionSubject>;
}

pub trait RecipeAccounting {
    fn settled_within(&self, budget: &CollectionBudget) -> bool;
}

const MAX_SUBJECTS_PER_RECIPE: usize = 8;
pub const MAX_TELEMETRY_RECIPES: usize = 128;

/// A selected provider declares one bounded, unambiguous native source per selector and subject.
/// Empty means undeclared support and never authorizes a source from another provider's catalog.
pub fn recipe_catalog_is_valid<S: RecipeSelection>(recipes: &[RecipeDescriptor<S, S::Scope, S::Work>]) -> bool {
    let mut ids = std::collections::BTreeSet::new();
    recipes.len() <= MAX_TELEMETRY_RECIPES
        && recipes.iter().enumerate().all(|(index, recipe)| {
            recipe.is_valid()
                && !recipe.selector.is_local_output()
                && ids.insert(&recipe.id)
                && recipes[..index].iter().all(|before| {
                    before.selector != recipe.selector
                        || before
                            .subjects
                            .iter()
                            .all(|one| !recipe.subjects.iter().any(|other| one.is_the_same_as(*other)))
                })
        })
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "resource", rename_all = "kebab-case")]
pub enum RecipeSubject {
    Database,
    /// A question may ask a database for it. The schedule doesn't, because the whole server has it once or not at all.
    DatabaseWhenAsked,
    Shared(SharedResourceKind),
}

impl RecipeSubject {
    /// Whether both are about the same kind of target, however it's asked.
    pub fn is_the_same_as(self, other: Self) -> bool {
        self == other || self.is_database() && other.is_database()
    }

    pub const fn is_database(self) -> bool {
        matches!(self, Self::Database | Self::DatabaseWhenAsked)
    }

    pub fn accepts(&self, subject: &CollectionSubject) -> bool {
        match (self, subject) {
            (Self::Database | Self::DatabaseWhenAsked, CollectionSubject::Database) => true,
            (Self::Shared(expected), CollectionSubject::Shared { resource }) => *expected == resource.kind,
            _ => false,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum RecipeAdmission<S, Scope, Work> {
    /// Bounded rows, read-only SQL and a passing local fixture are not production work-cost qualification.
    Unqualified,
    /// Source-owned, versioned native safety policy. This is not measured CPU, grants or work-cost approval.
    BuiltinSafety(Box<BuiltinRecipeSafety<S>>),
    /// Source-issued approval for one exact native context. Authentication and the selected source's pure
    /// native-cost verifier are mandatory; structural receipt/accounting validity never grants native admission.
    Measured(Box<RecipeCostReceipt<S, Scope, Work>>),
}

impl<S: RecipeSelection> RecipeAdmission<S, S::Scope, S::Work> {
    /// Without a policy of its engine, nobody has said that the cost of a recipe is acceptable.
    pub fn builtin(policy: Option<BuiltinRecipeSafety<S>>) -> Self {
        policy.map_or(Self::Unqualified, |policy| Self::BuiltinSafety(Box::new(policy)))
    }

    pub fn matches_component(&self, component: &culprit_model::ComponentVersion) -> bool {
        match self {
            Self::Unqualified => false,
            Self::BuiltinSafety(policy) => policy.is_valid() && policy.component == *component,
            Self::Measured(receipt) => receipt.is_valid() && receipt.component == *component,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RecipeDescriptor<S, Scope, Work> {
    pub id: String,
    pub version: u32,
    /// How long after it happened an event can still reach the source. Each window of events covers this time once more.
    pub late_by_seconds: u32,
    pub purpose: RecipePurpose,
    pub selector: S,
    pub subjects: Vec<RecipeSubject>,
    /// The same source-owned clamp supplies native construction and this declared upper envelope.
    pub budget: CollectionBudget,
    /// An implementation declaration does not establish live product/version/permission availability.
    pub admission: RecipeAdmission<S, Scope, Work>,
    /// How long the server keeps the samples that this reads. What nobody has read by then is lost. None if its
    /// vendor names no time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub keeps_seconds: Option<u32>,
    /// What this read adds to. None only if no read of its engine checks the load of the server, because then nothing
    /// stops one for a single resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub uses: Option<ReadUse>,
}

impl<S: RecipeSelection> RecipeDescriptor<S, S::Scope, S::Work> {
    pub fn is_valid(&self) -> bool {
        valid_key(&self.id)
            && self.version > 0
            && self.selector.valid_selector()
            && !self.subjects.is_empty()
            && self.subjects.len() <= MAX_SUBJECTS_PER_RECIPE
            && self
                .subjects
                .iter()
                .enumerate()
                .all(|(index, one)| !self.subjects[..index].iter().any(|other| one.is_the_same_as(*other)))
            && self.budget.validate().is_ok()
            && match &self.admission {
                RecipeAdmission::Unqualified => true,
                RecipeAdmission::BuiltinSafety(policy) => policy.matches_recipe(self),
                RecipeAdmission::Measured(receipt) => receipt.matches_recipe(self),
            }
    }

    /// Match the exact admitted proof as well as the descriptor that supplied it. The key would also fit a receipt whose
    /// measurement was exchanged.
    pub fn admits_measured(&self, receipt: &RecipeCostReceipt<S, S::Scope, S::Work>) -> bool {
        let RecipeAdmission::Measured(selected) = &self.admission else { return false };
        receipt.matches_recipe(self)
            && receipt.proof().is_ok_and(|proof| selected.proof().is_ok_and(|selected| proof == selected))
    }

    pub fn admits_builtin(&self, policy: &BuiltinRecipeSafety<S>) -> bool {
        matches!(&self.admission, RecipeAdmission::BuiltinSafety(selected) if policy == selected.as_ref())
            && policy.matches_recipe(self)
    }

    pub fn accepts(&self, request: &S::Request) -> bool {
        self.is_valid()
            && self
                .selector
                .selected_subject(request)
                .is_some_and(|requested| self.subjects.iter().any(|subject| subject.accepts(requested)))
    }

    /// Whether the standard schedule reads this from such a target.
    pub fn is_scheduled_for(&self, target: &CollectionSubject) -> bool {
        let is_scheduled = |subject: &&RecipeSubject| **subject != RecipeSubject::DatabaseWhenAsked;
        self.purpose.serves(RecipePurpose::Baseline)
            && self.subjects.iter().filter(is_scheduled).any(|subject| subject.accepts(target))
    }

    /// Whether a schedule sends this with the approval of its build. Its reader checks the source against that first.
    pub fn is_approved_baseline(&self) -> bool {
        self.purpose.serves(RecipePurpose::Baseline) && matches!(self.admission, RecipeAdmission::BuiltinSafety(_))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, TS)]
#[serde(rename_all = "kebab-case")]
pub enum RecipeQualificationState {
    Installed,
    Revoked,
    Refused,
}

#[derive(Clone, Debug, Serialize, TS)]
#[ts(rename = "RecipeQualificationSummaryFields", export_to = "protocol/")]
pub struct RecipeQualificationSummary<Work> {
    pub recipe_id: String,
    pub recipe_version: u32,
    pub state: RecipeQualificationState,
    pub approval_id: Option<String>,
    pub capture: Option<culprit_model::CaptureIdentity>,
    pub source_queries: Option<u32>,
    pub read_work: Option<Work>,
    pub gaps: Vec<crate::RecipeQualificationGap>,
}

/// Only executable provider policy issues this decision; serialized evidence cannot instantiate authority.
pub enum RecipeQualificationAssessment<Receipt> {
    Approve(Box<Receipt>),
    Refuse(Vec<crate::RecipeQualificationGap>),
}
