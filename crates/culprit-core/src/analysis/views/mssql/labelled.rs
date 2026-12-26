//! Hand one saved read of labels and values to the engine that words it. The engine's table says how, so nothing here
//! names a section.

use crate::telemetry::{CapturedOperationalRead, CollectionDescription, TelemetryRecord};
use crate::{Observation, SnapshotDraft as Snapshot};
use culprit_evidence::original_projection::state::{
    SnapshotRow,
    reports::{SnapshotEvidence, SnapshotSources},
};
use culprit_model::{
    GenericSection, MeasurementScope, Result, SourceOutcome, SourceState, StateSourceCoverage,
    error_detail::{CollectionStop, DeliveryProblem},
    locate_error,
};
/// What the engine says about each section, for hosts that don't depend on it.
pub use culprit_mssql::labelled::{AgentView, Archive, Attach, labelled};
use culprit_mssql::{
    facts::{scan, snapshot::SnapshotSample},
    labelled::{AttachedRead, Authority, Explain, InScan, LabelledRead, LabelledRow, ScannedRows},
    resources::{
        pool::{self, operational::PoolPopulation, settings},
        sample::{ResourcePoint, ResourceSample},
    },
};
use culprit_mssql_portable::capture::LabelledSection;
use culprit_protocol::{
    capture_history::RecordedRead,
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

/// Explain what a scan has for a section: the saved read that it carries, or the rows that it read itself.
pub fn explain_scan(section: LabelledSection, snapshot: &Snapshot) -> Result<Option<GenericSection>> {
    let row = labelled(section);
    let attached = culprit_mssql::facts::scan::attached_section(snapshot, section);
    let own = match row.in_scan {
        InScan::Nothing => None,
        InScan::Rows(explain) => explain(&scanned_rows(snapshot, row.decl.source, attached.is_some())?)?,
    };
    match attached {
        None => Ok(own),
        Some(AttachedRead::Samples(read)) => {
            if matches!(row.attach, Attach::Allowed { scope: MeasurementScope::Database, .. })
                && !snapshot.matches_captured_database(&read.description.target)
            {
                return Err(locate_error!(invalid()));
            }
            explain_captured(section, read).map(Some)
        }
        Some(AttachedRead::Settings(RecordedRead::Captured { read })) => explain_captured(section, read).map(Some),
        Some(AttachedRead::Settings(RecordedRead::Unavailable { reason })) => {
            let outcome = SourceOutcome {
                source: row.decl.source_id(),
                state: SourceState::Unavailable,
                reason: Some(reason.clone().into()),
            };
            Ok(Some(row.decl.without_read(snapshot.section_origin()?, &outcome)))
        }
    }
}

/// Attach a saved read to a scan that has none, unless the scan read the same numbers itself.
pub fn attach_section(
    snapshot: &mut Snapshot,
    section: LabelledSection,
    read: Box<CapturedOperationalRead>,
) -> Result<()> {
    let Attach::Allowed { scope, .. } = labelled(section).attach else {
        return Err(DeliveryProblem::InvalidContract.error());
    };
    if scan::has_saved_section(snapshot, section)? || !leaves_room_for_saved(section, snapshot) {
        return Err(DeliveryProblem::Conflict.error());
    }
    if scope == MeasurementScope::Database && !snapshot.matches_captured_database(&read.description.target) {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    scan::set_saved_section(snapshot, section, Some(read))
}

/// Rows that the scan read itself and a saved read of the same section would be counted twice.
fn leaves_room_for_saved(section: LabelledSection, snapshot: &Snapshot) -> bool {
    let row = labelled(section);
    match row.in_scan {
        InScan::Nothing => true,
        InScan::Rows(explain) => scanned_rows(snapshot, row.decl.source, true).and_then(|rows| explain(&rows)).is_ok(),
    }
}

fn scanned_rows<'a>(snapshot: &'a Snapshot, source: &str, attached: bool) -> Result<ScannedRows<'a>> {
    let pressure = snapshot.pressure.as_ref().map(|pressure| &pressure.native);
    Ok(ScannedRows {
        scan: snapshot.section_origin()?,
        database: &snapshot.server.database,
        outcome: snapshot.sources.iter().find(|outcome| outcome.source == source),
        attached,
        counters: pressure.and_then(|native| native.resource_counters.as_deref()).unwrap_or_default(),
        log_rates: pressure
            .and_then(|native| native.configured_log_rates.as_deref())
            .map(|read| (read, snapshot.compare_target_namespace(&read.context.target))),
        suspect_pages: snapshot.mssql_suspect_pages(),
    })
}

/// What a saved read recorded about the section's own source, if the read holds up as that section.
pub fn captured_coverage(section: LabelledSection, read: &CapturedOperationalRead) -> Result<&StateSourceCoverage> {
    explain_captured(section, read)?;
    read.source_coverage(labelled(section).decl.source).ok_or_else(|| locate_error!(invalid()))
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
    let authority = match settings::recorded_membership(source)? {
        Some(membership) => Some(Authority::Settings(membership)),
        None => pool::recorded_authority(source)?.map(Authority::Pool),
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
