//! What an engine's own scheduler recorded, for the one report about jobs.
//!
//! The host checks the read, gives each run its place in time, counts the rows and says how each source ended. The
//! engine says which runs its rows record, and how it explains them.

use culprit_model::{
    Result, Roster,
    dialect::Dialect,
    i18n::{Message, ReportText},
    reports::jobs::{JobEntry, NativeExecution},
};
use culprit_protocol::scheduler::{SchedulerMetadata, SchedulerSnapshot};

/// A saved read of a scheduler. The rows are the host's.
pub struct ScheduleRead<'a, Metadata, Row> {
    pub snapshot: &'a SchedulerSnapshot<Metadata, Row>,
    /// Whether the host has every row that the read recorded.
    pub complete: bool,
}

impl<Metadata: SchedulerMetadata<Row>, Row> ScheduleRead<'_, Metadata, Row> {
    pub fn is_valid(&self) -> bool {
        self.snapshot.is_valid_read(self.complete)
    }
}

/// What the host lends for a report.
pub struct ReportScope<'a> {
    /// The most entries that the report may show. Which ones come first is the engine's choice.
    pub limit: usize,
    pub roster: &'a Roster,
    pub dialect: &'a dyn Dialect,
}

pub struct ScheduleReport {
    pub title: ReportText,
    pub summary: ReportText,
    /// What the rows can't show. What holds for every scheduler's runs, the host adds itself.
    pub limitations: Vec<ReportText>,
    pub entries: Vec<JobEntry>,
}

/// A run in the engine's own terms.
pub type OwnRun<Own, Row> = NativeExecution<
    <Own as OwnSchedule<Row>>::Identity,
    <Own as OwnSchedule<Row>>::Time,
    <Own as OwnSchedule<Row>>::Diagnostics,
>;

/// An engine with a scheduler implements it on its facts.
pub trait OwnSchedule<Row: 'static>: Sized {
    type Metadata: SchedulerMetadata<Row> + 'static;
    /// Which run a record stands for.
    type Identity;
    /// The clock of a run.
    type Time;
    /// What the server said when a run ended. `Infallible` for a scheduler that never records it.
    type Diagnostics;

    /// `None` if the fact is anything but a saved read of the scheduler.
    fn schedule(&self) -> Option<ScheduleRead<'_, Self::Metadata, Row>>;

    /// Under which conditions the server gave its runs their names. Two runs with the same name but another namespace
    /// aren't the same run.
    fn namespace(metadata: &Self::Metadata) -> Result<Vec<u8>>;

    /// Every run that the rows record, each with its row. A row that isn't about a run is left out.
    fn runs<'a>(read: &ScheduleRead<'a, Self::Metadata, Row>) -> Result<Vec<(&'a Row, OwnRun<Self, Row>)>>;

    /// Title and detail for a timeline event placed in a source-qualified active window, if this scheduler produces one.
    fn active_window_event(job: &str) -> Option<(Message, Message)>;

    /// The host has checked the read before it asks.
    fn report(read: &ScheduleRead<'_, Self::Metadata, Row>, scope: &ReportScope<'_>) -> Result<ScheduleReport>;
}
