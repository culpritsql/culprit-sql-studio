//! Evidence about what a family of captured statements differs in.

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
