//! A buffer explains its own retained observations. It cannot establish current
//! resource ownership or infer a complete incident history from an empty read.
use culprit_model::{
    SharedResourceIdentity, SourceOutcome, SourceState,
    i18n::ReportText,
    message,
    plan::{ActivityClient, DefinitionPayload, deadlock::Deadlock},
    sections::RetainedFailureExplanation,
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
pub trait NativeFailureBuffer<'a> {
    fn source(&self) -> FailureSource<'a>;
    fn is_valid(&self) -> bool;
    fn limitations(&self) -> Vec<ReportText>;
    fn entries(&self) -> Vec<RetainedFailureExplanation>;
}

/// The server's own error says that the statement didn't get a lock that somebody else held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockFailure {
    /// It waited for as long as it may, or it wasn't allowed to wait at all.
    NotInTime,
    /// The server ended it to resolve a deadlock.
    Deadlock,
}

/// One failure of a server's log, as the engine that knows the log describes it. Only what that row says is in here, so
/// none of it is a causal identity.
#[derive(Clone, Debug, Default)]
pub struct RecordedFailure<'a> {
    /// Its place in the read, which also finds its explanation.
    pub position: u32,
    /// `None` if the log doesn't say in which time zone.
    pub at: Option<&'a str>,
    /// The name of the database in which it failed.
    pub database: Option<&'a str>,
    /// The number of the session that failed, if the log has it. Another session can have the same one later.
    pub session: Option<&'a str>,
    /// `None` for every other error.
    pub lock: Option<LockFailure>,
    /// What failed, if the log has it. That can be a whole batch.
    pub statement: Option<&'a DefinitionPayload>,
    pub client: Option<&'a ActivityClient>,
    /// Everybody in the deadlock that it ended, if the log names them.
    pub deadlock: Option<Deadlock>,
}

/// Presentation is attached by the event owner. Metadata queries and invalid
/// capture paths never construct a single translated explanation.
pub struct FailureView<'a, Event> {
    pub batch: &'a culprit_model::native_failures::NativeFailureBatch<Event>,
    pub limitations: fn(&[Event]) -> Vec<ReportText>,
    pub explain: fn(&Event) -> RetainedFailureExplanation,
}

impl<'a, Event: culprit_model::native_failures::NativeFailureEvent> NativeFailureBuffer<'a> for FailureView<'a, Event> {
    fn source(&self) -> FailureSource<'a> {
        FailureSource::new(&self.batch.source, &self.batch.observations, self.batch.resource.as_ref())
    }

    fn is_valid(&self) -> bool {
        self.batch.is_valid()
    }

    fn limitations(&self) -> Vec<ReportText> {
        (self.limitations)(&self.batch.observations)
    }

    fn entries(&self) -> Vec<RetainedFailureExplanation> {
        self.batch.observations.iter().map(self.explain).collect()
    }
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
