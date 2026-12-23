//! Hand one saved read of labels and values to the engine that words it. The engine's table says how, so nothing here
//! names a section.

use crate::Observation;
use crate::telemetry::{
    CapturedOperationalRead, CollectionDescription, TelemetryRecord, mssql_pool_current_authority,
    mssql_pool_settings_membership,
};
use culprit_evidence::original_projection::state::{
    SnapshotRow,
    reports::{SnapshotEvidence, SnapshotSources},
};
use culprit_model::{
    GenericSection, Result,
    error_detail::{CollectionStop, DeliveryProblem},
    locate_error,
};
/// What the engine says about each section, for hosts that don't depend on it.
pub use culprit_mssql::labelled::{AgentView, Archive, labelled};
use culprit_mssql::{
    facts::snapshot::SnapshotSample,
    labelled::{Authority, Explain, LabelledRead, LabelledRow},
    resources::{
        pool::operational::PoolPopulation,
        sample::{ResourcePoint, ResourceSample},
    },
};
use culprit_mssql_portable::capture::LabelledSection;
use culprit_protocol::{
    captured_snapshot::{CapturedPopulation, CapturedSnapshotRead},
    settings::SettingObservation,
};

/// A saved row that a section of labels and values can be made of.
pub trait SectionRow: SnapshotRow<TelemetryRecord> {
    fn labelled(&self) -> Option<(&str, LabelledRow<'_>)>;
    fn belongs_to(&self, population: &PoolPopulation<'_>) -> bool;
}

impl SectionRow for Observation {
    fn labelled(&self) -> Option<(&str, LabelledRow<'_>)> {
        let row = match self.resource_point() {
            Some(ResourcePoint::Counters(counters)) => LabelledRow::Counters(counters),
            _ => self.native_fact()?.labelled_row()?,
        };
        self.is_valid().then_some((&self.key, row))
    }

    fn belongs_to(&self, population: &PoolPopulation<'_>) -> bool {
        population.accepts(self)
    }
}

impl SectionRow for SettingObservation {
    fn labelled(&self) -> Option<(&str, LabelledRow<'_>)> {
        Some((&self.name, LabelledRow::Setting(self)))
    }

    fn belongs_to(&self, _: &PoolPopulation<'_>) -> bool {
        false
    }
}

/// Explain a saved read that stands on its own, after checking its rows against its receipt again.
pub fn explain_captured<Row>(
    section: LabelledSection,
    read: &CapturedSnapshotRead<CollectionDescription, Row>,
) -> Result<GenericSection>
where
    Row: SectionRow + Clone,
    CollectionDescription: CapturedPopulation<Row, Record = TelemetryRecord>,
    TelemetryRecord: From<Row>,
{
    if !read.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let header = read.description.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    if !crate::local_capture_analysis::mssql::section_datasets(section).contains(&header.dataset) {
        return Err(locate_error!(invalid()));
    }
    sources(section).interpret_local(read, |rows| explain_recorded(section, rows))
}

/// The same for a read whose receipt the caller has just checked.
pub(crate) fn explain_admitted(section: LabelledSection, read: &CapturedOperationalRead) -> Result<GenericSection> {
    sources(section).interpret_local(read, |rows| explain_recorded(section, rows))
}

/// Explain the rows that a capture recorded for the section's own source.
pub fn explain_recorded<Row: SectionRow>(
    section: LabelledSection,
    input: SnapshotEvidence<'_, CollectionDescription, Row>,
) -> Result<GenericSection> {
    let source = input.source;
    let selected = input.selected(labelled(section).decl.source)?;
    let authority = match mssql_pool_settings_membership(source)? {
        Some(membership) => Some(Authority::Settings(membership)),
        None => mssql_pool_current_authority(source)?.map(Authority::Pool),
    };
    if let Some(Authority::Pool(pool)) = authority
        && pool.native.is_some()
        && !source
            .observation
            .snapshot()
            .and_then(|snapshot| pool.operational_population(snapshot))
            .is_some_and(|population| selected.rows().iter().all(|row| row.belongs_to(&population)))
    {
        return Err(locate_error!(invalid()));
    }
    explain_rows(
        section,
        LabelledRead {
            context: source.snapshot_read_context()?,
            execution: source.observation.execution_context(),
            coverage: selected.coverage,
            authority,
            rows: Vec::new(),
            read_complete: input.read_complete,
        },
        selected.rows(),
    )
}

/// Word the rows of one source. The caller has bound them to their read.
pub(crate) fn explain_rows<'a, Row: SectionRow>(
    section: LabelledSection,
    mut read: LabelledRead<'a>,
    rows: &[&'a Row],
) -> Result<GenericSection> {
    let Explain::Rows(explain) = labelled(section).explain else {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    };
    read.rows = rows
        .iter()
        .map(|&row| row.labelled().filter(|_| row.source_name() == read.coverage.source))
        .collect::<Option<_>>()
        .ok_or_else(|| locate_error!(invalid()))?;
    explain(&read)
}

/// Only an operational capture can hold more sources than the section's own.
pub(crate) fn sources(section: LabelledSection) -> SnapshotSources {
    match labelled(section).dataset {
        culprit_protocol::DatasetFields::Operational => SnapshotSources::All,
        _ => SnapshotSources::Sole,
    }
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}
