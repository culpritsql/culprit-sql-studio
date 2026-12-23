//! Evidence about what a family of captured statements differs in.

use crate::evidence::requirements::{QueryMeasure, Requirement};
use std::sync::LazyLock;

use crate::{Applicability, CheckDecl, SharedCheck};
use culprit_model::{
    coverage::sources,
    finding::{Category, ElapsedTimeExplanation},
};

/// The optional native cache diagnosis contributes to the same family as
/// the portable statement diagnosis, restricted to its own engine.
pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::QueryFamily,
        Category::Queries,
        &[Requirement::Query(QueryMeasure::FamiliesOrPlanCache), Requirement::Source(sources::QUERY_FAMILIES)],
        || crate::CheckText {
            title: culprit_model::t!("check.query_family.info.title"),
            description: culprit_model::t!("check.query_family.info.description"),
        },
    );
    declaration.applicability = Applicability::Where(|engine| engine.spec().query_family_grouping().is_some());
    declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
    declaration
});

/// Grammar and actions supplied by the registered statement owner. Without
/// them only observed differences between captured statements can qualify.
#[derive(Clone, Copy)]
pub struct FamilyPolicy {
    pub sample_split: fn(&str) -> Option<SampleSplit>,
    pub statement_body: fn(&str) -> &str,
    pub parameterize_database: fn(&crate::Wording<'_>) -> Option<culprit_model::SuggestedSql>,
}

impl FamilyPolicy {
    pub const OBSERVED_ONLY: Self =
        Self { sample_split: |_| None, statement_body: |text| text, parameterize_database: |_| None };
}

#[derive(Debug, PartialEq)]
pub enum SampleSplit {
    Values,
    Declarations(Vec<String>),
    Unknown,
}
