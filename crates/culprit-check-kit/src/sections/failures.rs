//! A buffer explains its own retained observations. It cannot establish current
//! resource ownership or infer a complete incident history from an empty read.
use culprit_model::{
    SharedResourceIdentity, SourceOutcome, SourceState, i18n::ReportText, message, sections::RetainedFailureExplanation,
};

/// Preserve the source's native extent independently from warehouse coverage.
pub struct FailureSource<'a> {
    pub name: &'a str,
    pub count: usize,
    owned: bool,
}

impl<'a> FailureSource<'a> {
    pub fn new<T>(name: &'a str, rows: &[T], resource: Option<&SharedResourceIdentity>) -> Self {
        Self { name, count: rows.len(), owned: resource.is_some() }
    }

    pub fn accepts(&self, outcome: Option<&SourceOutcome>) -> bool {
        outcome.is_none_or(|source| {
            source.source == self.name
                && (self.count == 0
                    || !matches!(
                        source.state,
                        SourceState::Empty | SourceState::Unavailable | SourceState::NotApplicable
                    ))
        })
    }

    pub fn limitations(
        &self,
        mut general: Vec<ReportText>,
        native: Vec<ReportText>,
        source: Option<&SourceOutcome>,
    ) -> Vec<ReportText> {
        if !self.owned {
            general.push(message!("view.memory_failures.limit.unowned").into());
        }
        general.extend(native);
        match source.map(|source| source.state) {
            None => general.push(message!("view.memory_failures.limit.source_unknown").into()),
            Some(SourceState::Partial) => general.push(message!("view.memory_failures.limit.source_partial").into()),
            Some(SourceState::Unavailable | SourceState::NotApplicable) => {
                general.push(message!("view.memory_failures.limit.source_unavailable").into())
            }
            Some(SourceState::Collected | SourceState::Empty) => {}
        }
        general
    }
}

/// A source lookup and a validity check never construct or translate event text.
pub trait NativeFailureBuffer {
    fn source(&self) -> FailureSource<'_>;
    fn is_valid(&self) -> bool;
    fn limitations(&self) -> Vec<ReportText>;
    fn entries(&self) -> Vec<RetainedFailureExplanation>;
}

pub fn entry(position: u32, words: (ReportText, ReportText, ReportText)) -> RetainedFailureExplanation {
    let (title, explanation, investigation) = words;
    RetainedFailureExplanation {
        position,
        title,
        explanation,
        investigation,
        verify: message!("view.native_failures.verify").into(),
        title_message: None,
    }
}
