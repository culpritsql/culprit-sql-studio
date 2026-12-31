//! The incidents that an engine finds in the rows of one capture.
//!
//! The host checks the receipt, the place and the shape of a row, and that the capture belongs to this engine. The
//! engine says which of its captures can hold incidents, which one a row shows, and what shows that it's over.

use crate::incident_limit::{Extent, LimitedIncident};
use culprit_model::{Result, i18n::Message, replication::NativeReplicationSample};
use culprit_protocol::{
    DatasetFields, DiagnosticEvidenceRef,
    derived_diagnosis::explanation::IncidentExplanation,
    diagnostic_revision::{NativeIncident, WorkRow},
    own_incidents::OwnIncident,
    own_rows::{FactOwner, OwnRows, RowView},
};

/// An incident of one engine, with everything that only the engine knows about it.
pub trait KnownIncident: NativeIncident + LimitedIncident {}
impl<T: NativeIncident + LimitedIncident> KnownIncident for T {}

/// One capture, as its engine sees it when it looks for incidents.
pub struct IncidentRead<'a, Own: FactOwner, Source> {
    pub source: &'a Source,
    pub dataset: DatasetFields<Own::Dataset>,
    pub recorded: Recorded<'a, Own>,
}

/// What the read recorded about itself besides its snapshot.
pub enum Recorded<'a, Own> {
    Nothing,
    /// Where and when it ran.
    Acquisition,
    /// The engine's own description of it.
    Scope(&'a Own),
    /// A receipt that only the host reads, such as that of a question.
    Other,
}

pub enum IncidentRow<'a, Own, Row> {
    Operational(RowView<'a, Own, Row>),
    /// One copy of the data, and how far it is.
    Replica {
        source: &'a str,
        sample: ReplicaSample<'a, Own>,
    },
}

pub enum ReplicaSample<'a, Own> {
    /// In the form that several engines share.
    Shared(&'a NativeReplicationSample),
    Own(&'a Own),
}

/// What all rows of a capture say together about its incidents. It is worked out once for a capture.
pub trait CaptureContext {
    /// Adds to the words about the incident in the row at this position. `cite` names any row of the capture as evidence.
    fn explain(
        &self,
        position: usize,
        answer: &mut IncidentExplanation,
        cite: &dyn Fn(usize) -> Result<DiagnosticEvidenceRef>,
    ) -> Result<()>;
}

type Family<Own, Source, Row> = <<Own as OwnIncidents<Source, Row>>::Incident as OwnIncident>::Family;

pub trait OwnIncidents<Source, Row>: OwnRows<Source, Row> {
    type Incident: OwnIncident;

    /// The families that a capture with this dataset and record can belong to. The place of the read decides which of
    /// them it is.
    fn families(read: &IncidentRead<'_, Self, Source>) -> &'static [Family<Self, Source, Row>];

    /// The incident that this row shows by itself.
    fn incident(
        family: Family<Self, Source, Row>,
        read: &IncidentRead<'_, Self, Source>,
        row: &IncidentRow<'_, Self, Row>,
    ) -> Option<Self::Incident>;

    /// The incidents that only all rows together show, each with the place of its row. `None` for a family whose rows
    /// each speak for themselves.
    fn incidents_of_all(
        family: Family<Self, Source, Row>,
        read: &IncidentRead<'_, Self, Source>,
        rows: &[Option<RowView<'_, Self, Row>>],
    ) -> Option<Vec<(usize, Self::Incident)>>;

    /// Whether the row still says what it said when all rows together showed this incident. `None` if the row shows the
    /// incident by itself.
    fn still_says(
        incident: &Self::Incident,
        read: &IncidentRead<'_, Self, Source>,
        row: &IncidentRow<'_, Self, Row>,
    ) -> Option<bool>;

    /// What the row says of the time of an incident, if its case doesn't keep that. `None` for every other row.
    fn dated_row<'a>(
        read: &IncidentRead<'_, Self, Source>,
        row: &IncidentRow<'a, Self, Row>,
    ) -> Option<&'a <Self::Incident as OwnIncident>::DatedRow>;

    /// What the row says about work that starts again and again, such as a job, and the work itself as `happens_to` of its
    /// failures names it. `None` for a run that failed, which is an incident, and for every other row.
    fn work(
        family: Family<Self, Source, Row>,
        read: &IncidentRead<'_, Self, Source>,
        row: &IncidentRow<'_, Self, Row>,
    ) -> Option<(Vec<String>, WorkRow)>;

    /// Whether the row shows that an incident of this family is over. A row that is missing or that can't tell shows
    /// nothing.
    fn is_over(
        family: Family<Self, Source, Row>,
        read: &IncidentRead<'_, Self, Source>,
        row: &IncidentRow<'_, Self, Row>,
    ) -> bool;

    /// The reason that the server gave for the incident in this row.
    fn verdict(
        incident: &Self::Incident,
        read: &IncidentRead<'_, Self, Source>,
        row: &IncidentRow<'_, Self, Row>,
    ) -> Option<<Self::Incident as OwnIncident>::Verdict>;

    /// What the row that proves an incident adds to the words about it.
    fn detail(
        incident: &Self::Incident,
        read: &IncidentRead<'_, Self, Source>,
        row: &IncidentRow<'_, Self, Row>,
    ) -> Option<Message>;

    /// How far the trouble goes in a row whose own fact can't say it, because its source decides or because it holds plain
    /// counters. `None` for every other row. For a queue it is also what a row without anybody in it says, and a part that
    /// nobody could count has no number.
    fn extent(read: &IncidentRead<'_, Self, Source>, row: &IncidentRow<'_, Self, Row>) -> Option<Extent>;

    /// What the other rows of the same capture add to the words about its incidents, such as the step at which a run
    /// failed. `complete` says whether the host has every row. `None` if they add nothing.
    fn context<'a>(
        read: &IncidentRead<'a, Self, Source>,
        rows: Vec<Option<RowView<'a, Self, Row>>>,
        complete: bool,
    ) -> Option<Box<dyn CaptureContext + 'a>>
    where
        Self: 'a;
}
