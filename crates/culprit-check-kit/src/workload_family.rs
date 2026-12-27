//! Evidence about what a family of captured statements differs in.

use crate::evidence::requirements::{QueryMeasure, Requirement};
use std::sync::LazyLock;

use crate::{Applicability, CheckDecl, SharedCheck};
use culprit_model::{
    QueryFamilyGrouping,
    finding::{Category, ElapsedTimeExplanation},
    i18n::{Message, MessageValue},
    message,
};

/// A report lists the worst families. An engine reads one more, so that a report can tell when there are others.
pub const MOST_FAMILIES: usize = 15;
pub const FAMILIES_READ: usize = MOST_FAMILIES + 1;

/// Fewer copies than this are no finding.
pub const fn fewest_copies(grouping: QueryFamilyGrouping) -> f64 {
    match grouping {
        QueryFamilyGrouping::CachedStatements => 20.0,
        QueryFamilyGrouping::NormalizedValueLists => 5.0,
    }
}

/// Why a family that isn't among those that were read can still be there. An engine reads the ones with the most copies
/// first, so nothing is missing when the last one has too few for a finding. `copies` is one count per family.
pub fn families_left_out(grouping: QueryFamilyGrouping, copies: impl ExactSizeIterator<Item = f64>) -> Option<Message> {
    let full = copies.len() >= FAMILIES_READ;
    (full && copies.min_by(f64::total_cmp) >= Some(fewest_copies(grouping)))
        .then(|| message!("evidence.families_left_out", count = MessageValue::Count(FAMILIES_READ as f64)))
}

/// The subject of the check's finding about the whole plan cache. Nobody can judge that one without the cache's totals.
pub const PLAN_CACHE_SUBJECT: &str = "plan-cache";

/// The optional native cache diagnosis contributes to the same family as
/// the portable statement diagnosis, restricted to its own engine.
pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::QueryFamily,
        Category::Queries,
        crate::who::MEASURED_STATEMENT,
        &[Requirement::Query(QueryMeasure::FamiliesOrPlanCache)],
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn families_are_left_out_when_the_read_was_full_and_its_last_family_is_a_finding() {
        let left_out = |grouping, read: usize, last: f64| {
            let copies = (1..read).map(|_| 500.0).chain([last]).collect::<Vec<_>>();
            families_left_out(grouping, copies.into_iter()).is_some()
        };
        for (grouping, fewest) in
            [(QueryFamilyGrouping::CachedStatements, 20.0), (QueryFamilyGrouping::NormalizedValueLists, 5.0)]
        {
            // Fifteen are listed, and the sixteenth tells that there are others.
            assert!(left_out(grouping, 16, fewest));
            assert!(!left_out(grouping, 16, fewest - 1.0), "one more family would have even fewer copies");
            assert!(!left_out(grouping, 15, fewest));
        }
        assert!(families_left_out(QueryFamilyGrouping::CachedStatements, std::iter::empty()).is_none());
        let said = families_left_out(QueryFamilyGrouping::CachedStatements, [500.0; 16].into_iter()).unwrap();
        assert_eq!(crate::test_support::unsorted_in(&said), Vec::<String>::new());
    }
}
