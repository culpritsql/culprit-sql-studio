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
        // How much a statement may go over is a part of what this policy stands for.
        let reads = recipe.reads().into_iter();
        let reaches = reads.map(|read| (read.source.name, format!("{}/{}", read.reach.rows, read.reach.bytes)));
        let reaches = reaches.collect::<Vec<_>>();
        let reaches = reaches.iter().map(|(source, reach)| (*source, reach.as_str()));
        let settings = crate::client::READ_SETTINGS.iter().copied().chain(reaches).collect::<Vec<_>>();
        let templates_sha256 = declared_read_fingerprint(drivers::DRIVERS, &settings, recipe.templates());
        DeclaredRecipe {
            id: recipe.id,
            version: recipe.version,
            kind: recipe.kind,
            budget: recipe.budget,
            templates_sha256,
        }
    })
}
