//! The troubles that a server's own records show, such as an entry of its log, a queue or an old transaction.
//!
//! The host checks the receipt, the place and the shape of a row, and that the capture belongs to this engine. The
//! engine says which of its captures can hold such a trouble, and which one a row shows.

use crate::{
    incident_limit::{DeclaredTrouble, LoggedFailure},
    own_incidents::IncidentRead,
};
use culprit_model::{
    MeasurementScope, NativeQueryIdentity, Result,
    finding::QueryPart,
    i18n::{Message, ReportText},
    plan::{ActivityClient, DefinitionPayload},
};
use culprit_protocol::{
    CollectionTarget, DiagnosticInputIneligibility, SourcePartition,
    derived_diagnosis::responsibility::Named,
    diagnostic_revision::Moment,
    own_rows::{OwnRows, RowView},
};
use std::{collections::BTreeSet, convert::Infallible};

/// What an engine says about a trouble in one of its rows, for the history of a case.
pub struct RecordedMeaning {
    pub title: Message,
    /// What the row says besides its title. `None` if the title says it all.
    pub mechanism: Option<Message>,
    pub action: Message,
    pub verify: Message,
    /// Other rows of the same capture that belong to it, by their places, and what each one adds.
    pub beside: Vec<(usize, ReportText)>,
    /// The statement that it happened to, if the row names one.
    pub statement: Option<MeantStatement>,
    /// The statements that other rows of the capture show at work on what the trouble is about.
    pub at_work: Vec<RecordedRun>,
    /// What the capture couldn't read about whoever is responsible, and why.
    pub limitations: Vec<Message>,
}

/// A statement that a server's own record names, and what the capture of that record knows about it.
pub struct MeantStatement {
    pub identity: NativeQueryIdentity,
    /// Whether it did itself what the record shows, or only had the trouble.
    pub part: QueryPart,
    /// Its text and the place of the row that has it. `None` if no row of this capture has it.
    pub text: Option<(usize, DefinitionPayload)>,
}

/// What a report counted of one statement.
#[derive(Clone, Debug, PartialEq)]
pub struct LoggedStatement {
    pub identity: NativeQueryIdentity,
    pub elapsed_ms: f64,
}

/// A run, or all runs of a statement in some minutes, as the server's record says.
pub struct RecordedRun {
    /// The place of the record in its capture.
    pub place: usize,
    pub statement: MeantStatement,
    pub client: Option<ActivityClient>,
    pub started_at: String,
    pub ended_at: String,
    /// How much it did of all that there was, if the server measured both.
    pub share: Option<Message>,
}

/// A trouble that a server recorded, with everything that only its engine knows about it.
pub trait KnownCondition {
    fn is_valid(&self) -> bool;
    fn declared(&self) -> DeclaredTrouble;
    /// What a case about it is called. It says what went wrong.
    fn title(&self) -> Message;
    /// The rows of one read that show the same trouble together. `None` if each row is a trouble of its own.
    fn group_namespace(&self) -> Option<&'static str>;
    /// To what it happens, so that the next read of it shows the same trouble, whatever else has changed in it. `None` if
    /// nothing of it can change.
    fn happens_to(&self) -> Option<Vec<&str>>;
    /// Whether a capture that measures this can show it.
    fn fits_measurement(&self, measured: MeasurementScope) -> bool;
    /// Whether it happened to one execution that the server keeps a record of. The host then asks for that record.
    fn has_execution_record(&self) -> bool;
}

/// The captures in which a server's records show one kind of trouble.
pub trait ConditionFamily: Copy + PartialEq + 'static {
    /// What a read of this place from this source measures, or why it can't open a case.
    fn qualify(
        self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
    ) -> std::result::Result<MeasurementScope, DiagnosticInputIneligibility>;

    /// Whether a trouble from this source can name an execution whose record can still be found later.
    fn names_executions(self, target: &CollectionTarget, source: &str) -> bool;
}

/// An engine whose records show such troubles only in its log.
impl ConditionFamily for Infallible {
    fn qualify(
        self,
        _: &CollectionTarget,
        _: &SourcePartition,
        _: &str,
    ) -> std::result::Result<MeasurementScope, DiagnosticInputIneligibility> {
        match self {}
    }

    fn names_executions(self, _: &CollectionTarget, _: &str) -> bool {
        match self {}
    }
}

pub trait OwnCondition: KnownCondition + PartialEq {
    type Family: ConditionFamily;

    /// The captures that can hold it. `None` for an entry of the server's log, which the host qualifies.
    fn family(&self) -> Option<Self::Family>;
}

type Family<Own, Source, Row> = <<Own as OwnConditions<Source, Row>>::Condition as OwnCondition>::Family;

pub trait OwnConditions<Source, Row>: OwnRows<Source, Row> {
    type Condition: OwnCondition;

    /// The family that a capture with this dataset and record belongs to.
    fn family(read: &IncidentRead<'_, Self, Source>) -> Option<Family<Self, Source, Row>>;

    /// The condition that this row shows.
    fn condition(
        family: Family<Self, Source, Row>,
        read: &IncidentRead<'_, Self, Source>,
        row: &RowView<'_, Self, Row>,
    ) -> Option<Self::Condition>;

    /// What the row at this place says about its trouble. `None` if the host has the words for the whole family. A row
    /// that shows no trouble is an error.
    fn meaning(
        family: Family<Self, Source, Row>,
        read: &IncidentRead<'_, Self, Source>,
        rows: &[Option<RowView<'_, Self, Row>>],
        place: usize,
    ) -> Result<Option<RecordedMeaning>>;

    /// The places of the rows that show nothing by themselves, because the rest of the capture says otherwise.
    fn left_out(
        family: Family<Self, Source, Row>,
        read: &IncidentRead<'_, Self, Source>,
        rows: &[Option<RowView<'_, Self, Row>>],
    ) -> Result<BTreeSet<usize>>;

    /// Whether the row shows that what it is about has no trouble of this family any more. A row that can't tell shows
    /// nothing.
    fn is_over(
        family: Family<Self, Source, Row>,
        read: &IncidentRead<'_, Self, Source>,
        row: &RowView<'_, Self, Row>,
    ) -> bool;

    /// The source in which this complete read shows that nobody holds or waits for anything any more. `None` if the rows
    /// don't show it. That rows are missing never does.
    fn cleared<'a>(
        family: Family<Self, Source, Row>,
        read: &IncidentRead<'_, Self, Source>,
        rows: &[Option<RowView<'a, Self, Row>>],
    ) -> Option<&'a str>;

    /// What an entry of the server's log is that counts even once. `None` if the engine reads no such log.
    fn failure(failed: LoggedFailure) -> Option<Self::Condition>;

    /// When the row says that it happened. `None` for everything that lasts.
    fn moment(condition: &Self::Condition, row: &RowView<'_, Self, Row>) -> Option<Moment>;

    /// Whom and what the row names as responsible for this condition.
    fn names(condition: &Self::Condition, row: &RowView<'_, Self, Row>) -> Vec<Named>;

    /// When the server wrote this entry of its log. `None` for every other row.
    fn logged_at(row: &RowView<'_, Self, Row>) -> Option<Moment>;

    /// What a request selects to read the record of the execution that the condition happened to. `None` if the row
    /// doesn't show this condition, or names no execution in this database.
    fn execution_lookup(
        condition: &Self::Condition,
        read: &IncidentRead<'_, Self, Source>,
        row: &RowView<'_, Self, Row>,
    ) -> Option<Self>;

    /// Whether this is such a selection, for an execution in this database.
    fn selects_execution(&self, target: &CollectionTarget) -> bool;

    /// The statement whose runs this row counts. `None` for every other row, and from an engine whose statements are
    /// counted in a capture of their own.
    fn logged_statement(_: &RowView<'_, Self, Row>) -> Option<LoggedStatement> {
        None
    }

    /// The record that such a selection has read. `None` if the capture has none, as always from an engine that keeps no
    /// such records.
    fn recorded_run(
        _: &Self::Condition,
        _: &IncidentRead<'_, Self, Source>,
        _: &[Option<RowView<'_, Self, Row>>],
    ) -> Option<RecordedRun> {
        None
    }
}
