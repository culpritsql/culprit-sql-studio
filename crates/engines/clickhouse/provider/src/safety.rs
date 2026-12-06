//! The scheduled baseline is limited to this compiled set of bounded system-table reads.
use culprit_clickhouse_knowledge::reads;
use culprit_protocol::{CollectionBudget, declared_read_fingerprint};

pub use reads::RecipeKind;
mod drivers;

pub struct DeclaredRecipe {
    pub id: &'static str,
    pub version: u32,
    pub kind: RecipeKind,
    pub budget: CollectionBudget,
    pub templates_sha256: String,
}

pub const SAFETY_POLICY_VERSION: u32 = 3;

pub fn declared_recipes() -> impl ExactSizeIterator<Item = DeclaredRecipe> {
    reads::recipes().map(|recipe| {
        let templates_sha256 =
            declared_read_fingerprint(drivers::RESOLVED, crate::client::READ_SETTINGS, recipe.templates());
        DeclaredRecipe {
            id: recipe.id,
            version: recipe.version,
            kind: recipe.kind,
            budget: recipe.budget,
            templates_sha256,
        }
    })
}
