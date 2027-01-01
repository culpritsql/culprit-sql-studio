//! The sections that are only labels and values: from a scan, from a saved read that a scan carries, and as JSON. Check
//! Kit stores, words and masks them.
use super::MssqlReport;
use crate::dataset::MssqlDataset;
use crate::{
    configured_log_rates,
    facts::{
        MssqlFact,
        scan::{self, OwnScan, SourceOf},
        snapshot::FactIn,
    },
    resources::{
        hyperscale_log_components, memory_clerks::report as memory_clerks, pool::settings::report as pool_settings,
        tempdb_metadata_memory::report as tempdb_metadata,
    },
    suspect_pages,
};
use culprit_check_kit::{
    own_reports::{Explained, ReportContext},
    sections::GenericDecl,
};
use culprit_model::{
    GenericSection, MeasurementScope, Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error,
};
use culprit_mssql_portable::capture::LabelledSection;
use culprit_protocol::{
    CollectionStop, DatasetFields,
    capture_history::RecordedRead,
    captured_snapshot::{CapturedPopulation, CapturedSnapshotRead},
    own_rows::HostRow,
    own_scan::{RowOf, ScanFacts, TakesReads},
    saved_report::{LendsRead, SavedRows},
    scan_places,
    settings::SettingObservation,
    source_observation::CollectionSource,
};
use serde_json::Value;

/// A section whose saved read a scan can carry.
pub(crate) struct Carried {
    pub decl: &'static GenericDecl,
    dataset: DatasetFields<MssqlDataset>,
    /// `None` is a capture of this section alone.
    only: Option<&'static [&'static str]>,
    /// Whose numbers they are. One database's belong only in a scan of that database, a server's in any scan.
    pub scope: MeasurementScope,
}

pub(super) const CLERKS: &[&str] = &[memory_clerks::SECTION.source];
pub(super) const TEMPDB_METADATA: &[&str] = &[tempdb_metadata::SECTION.source];

/// A copy of the scan that is given away keeps these rows as they were read. So a new section says here why none of its
/// rows can hold a value from a table or a statement.
pub(crate) const fn carried(section: LabelledSection) -> Carried {
    match section {
        // Rates, a time and the IDs of replicas and files.
        LabelledSection::HyperscaleLogComponents => Carried {
            decl: &hyperscale_log_components::SECTION,
            dataset: DatasetFields::Native(MssqlDataset::HyperscaleLogComponents),
            only: None,
            scope: MeasurementScope::Database,
        },
        // Sizes, and names that the server gives its own memory clerks.
        LabelledSection::MemoryClerks => Carried {
            decl: &memory_clerks::SECTION,
            dataset: DatasetFields::Operational,
            only: Some(CLERKS),
            scope: MeasurementScope::Server,
        },
        // Sizes, times and the IDs of the server's own memory consumers.
        LabelledSection::TempdbMetadataMemory => Carried {
            decl: &tempdb_metadata::SECTION,
            dataset: DatasetFields::Operational,
            only: Some(TEMPDB_METADATA),
            scope: MeasurementScope::Server,
        },
    }
}

/// Put a saved read into a scan that has none, unless the scan read the same numbers itself.
pub(super) fn keep<Row, Scan>(
    section: LabelledSection,
    scan: &mut Scan,
    read: Box<CapturedSnapshotRead<Row::Source, Row>>,
) -> Result<()>
where
    Row: HostRow<Source: CollectionSource>,
    Scan: TakesReads<FactIn<Row>>,
{
    if scan::has_saved_section::<Row, _>(scan, section)? || reads_it_itself(section, scan.counters()) {
        return Err(DeliveryProblem::Conflict.error());
    }
    if carried(section).scope == MeasurementScope::Database && !scan.is_about(read.description.target_partition().0) {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    scan::set_saved_section(scan, section, Some(read))
}

/// A saved read beside the scan's own rows of the same section would count each of them twice.
fn reads_it_itself(section: LabelledSection, counters: &[culprit_model::native_counters::NativeCounterSet]) -> bool {
    match section {
        LabelledSection::MemoryClerks => !memory_clerks::of_the_scan(counters).is_empty(),
        LabelledSection::HyperscaleLogComponents | LabelledSection::TempdbMetadataMemory => false,
    }
}

/// What the saved read of a scan says, explained like one from the archive.
pub fn explain_carried<Scan: OwnScan>(scan: &Scan, section: LabelledSection) -> Result<Option<GenericSection>> {
    let Some(read) = scan::saved_section(scan, section) else { return Ok(None) };
    let Carried { dataset, only, scope, .. } = carried(section);
    let read = read.lend_sources(dataset, only)?;
    let target = &read.context.target;
    let is_of_another = target.engine() != crate::ID || scope == MeasurementScope::Database && !scan.is_about(target);
    if is_of_another || reads_it_itself(section, scan.counters()) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let section = match section {
        LabelledSection::HyperscaleLogComponents => hyperscale_log_components::explain_saved::<RowOf<Scan>>(&read),
        LabelledSection::MemoryClerks => memory_clerks::explain_saved::<RowOf<Scan>>(&read),
        LabelledSection::TempdbMetadataMemory => tempdb_metadata::explain_saved::<RowOf<Scan>>(&read),
    };
    section.map(Some)
}

pub(super) fn suspect_pages<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport> {
    let section = suspect_pages::explain_scanned(context, scan);
    suspect_pages::SECTION.explained(context, section).map(MssqlReport::SuspectPages)
}

pub(super) fn configured_log_rates<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport> {
    let section = configured_log_rates::explain_scanned(context, scan);
    configured_log_rates::SECTION.explained(context, section).map(MssqlReport::ConfiguredLogRates)
}

pub(super) fn hyperscale_log_components<Scan: OwnScan>(
    context: &ReportContext<'_>,
    scan: &Scan,
) -> Explained<MssqlReport> {
    let section = explain_carried(scan, LabelledSection::HyperscaleLogComponents);
    hyperscale_log_components::SECTION.explained(context, section).map(MssqlReport::HyperscaleLogComponents)
}

pub(super) fn memory_clerks<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport> {
    let section = match explain_carried(scan, LabelledSection::MemoryClerks) {
        Ok(None) => memory_clerks::explain_scanned(context, scan),
        carried => carried,
    };
    memory_clerks::SECTION.explained(context, section).map(MssqlReport::MemoryClerks)
}

pub(super) fn tempdb_metadata_memory<Scan: OwnScan>(
    context: &ReportContext<'_>,
    scan: &Scan,
) -> Explained<MssqlReport> {
    let section = explain_carried(scan, LabelledSection::TempdbMetadataMemory);
    tempdb_metadata::SECTION.explained(context, section).map(MssqlReport::TempdbMetadataMemory)
}

pub(super) fn pool_settings<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport>
where
    SourceOf<Scan>: CapturedPopulation<SettingObservation, Record: From<SettingObservation>>,
{
    let section = scan::pool_settings(scan).map(|recorded| match recorded {
        RecordedRead::Captured { read } => pool_settings::explain_capture(read),
        RecordedRead::Unavailable { reason } => {
            let outcome = pool_settings::SECTION.unavailable(reason.clone());
            Ok(pool_settings::SECTION.without_read(context.section_origin()?, &outcome))
        }
    });
    pool_settings::SECTION.explained(context, section.transpose()).map(MssqlReport::PoolSettings)
}

/// A scan has one reading of its pool's settings. The same capture again changes nothing, and another one never takes
/// its place.
pub(super) fn keep_pool_settings<Request, Source, Row, Scan>(
    scan: &mut Scan,
    read: Box<CapturedSnapshotRead<Source, SettingObservation>>,
) -> Result<()>
where
    Source: PartialEq,
    Scan: ScanFacts<MssqlFact<Request, Source, Row>>,
{
    let original = RecordedRead::Captured { read };
    match scan.place(scan_places!(@place MssqlFact PoolSettings))? {
        Some(MssqlFact::PoolSettings(saved)) if **saved == original => Ok(()),
        Some(_) => Err(DeliveryProblem::Conflict.error()),
        None => {
            scan.fill(scan_places!(@place MssqlFact PoolSettings), Some(MssqlFact::PoolSettings(Box::new(original))))
        }
    }
}

/// The operator of the machine that holds the capture sees the names as they were read.
pub(super) fn local<Row: HostRow>(
    report: &MssqlReport,
    _: &dyn SavedRows<FactIn<Row>>,
    policy: Option<SqlDisclosure>,
) -> Result<Value> {
    let (decl, section) = report.labels().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
    Ok(decl.shown(section, policy))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// A host finds a section by its ID and a capture's coverage by its source.
    #[test]
    fn no_two_sections_share_an_id_or_a_source_and_each_one_that_a_scan_carries_is_a_report() {
        let sections = MssqlReport::LABELS;
        let ids: BTreeSet<_> = sections.iter().map(|section| section.id).collect();
        let sources: BTreeSet<_> = sections.iter().map(|section| section.source).collect();
        assert_eq!((ids.len(), sources.len()), (sections.len(), sections.len()));
        for &section in LabelledSection::ALL {
            let carried = carried(section);
            assert!(ids.contains(carried.decl.id), "{section:?}");
            assert!(carried.only.is_none_or(|only| only == [carried.decl.source]), "{section:?}");
        }
    }
}
