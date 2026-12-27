//! The focused questions that only one engine can ask, and what they mean for the recipes that ask them.

use crate::{collector_diagnostics::WholePoll, own_rows::FactOwner};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuestionRole {
    /// A bounded attempt to preserve evidence before the main read. Once it
    /// settles it cannot keep the incident's main question waiting for a retry.
    Preliminary,
    Primary,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecipeRules {
    pub role: QuestionRole,
    /// Whether a measured run of the question counts as its cost receipt.
    pub cost_receipt: bool,
    /// Whether the question can also run on the shared resource its participant belongs to.
    pub shared_execution: bool,
    /// The poll of which the question needs every row. `None` if it is about one request.
    pub whole_poll: Option<WholePoll>,
}

pub trait OwnRecipes: FactOwner {
    type Recipe: Copy;

    fn rules(recipe: Self::Recipe) -> RecipeRules;
}
