//! The sections that are only labels and values. One row of this table says all there is to say about one of them, so
//! that Core, the archive and the front doors never have to name it.

use culprit_check_kit::{preparation::PreparationSlot, sections::GenericDecl};
use culprit_model::{
    GenericSection, MeasurementScope, Result, SectionProvenance, SourceOutcome, StateSourceCoverage, catalog_key,
    native_counters::NativeCounterSet, time::Comparison,
};
use culprit_mssql_portable::capture::{LabelledSection, MssqlDataset};
use culprit_protocol::{
    CollectionStop, DatasetFields, NativeReadContext, capture_history::RecordedRead,
    captured_snapshot::CapturedSnapshotRead, settings::SettingObservation,
};
use std::sync::LazyLock;

use crate::{
    facts::MssqlFact,
    operational_sections as slot,
    resources::{
        hyperscale_log_components::HyperscaleLogComponent,
        log_rates::{ConfiguredLogRateLimits, ConfiguredLogRateRead},
        pool::{MssqlPoolCurrentAuthority, settings::MssqlPoolSettingsMembership},
    },
    suspect_pages::SuspectPagesRead,
};

pub struct Labelled {
    /// Its title, its source and the keys that its values may have.
    pub decl: &'static GenericDecl,
    /// Its place among the other sections of a report.
    pub slot: PreparationSlot,
    /// The saved capture that holds its rows.
    pub dataset: DatasetFields<MssqlDataset>,
    pub agent: AgentView,
    pub archive: Archive,
    pub attach: Attach,
    pub explain: Explain,
    pub in_scan: InScan,
}

/// Whether a scan can carry a saved read of the section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attach {
    Refused,
    Allowed {
        /// Whose numbers they are. One database's belong only in a scan of that database, a server's in any scan.
        scope: MeasurementScope,
        /// The option of the scan command that names the saved capture, and what its help says.
        option: &'static str,
        help: &'static str,
        shared: SharedRows,
    },
}

/// What is left of the saved rows in a copy of the scan that is given away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedRows {
    /// As they were read. The text says why they can't hold a value from a table or a statement.
    AsRead(&'static str),
    /// Nothing, and the report says that the read is missing.
    Withheld,
}

/// What a scan reads for the section itself, beside a saved read that was attached to it.
#[derive(Clone, Copy)]
pub enum InScan {
    Nothing,
    Rows(fn(&ScannedRows<'_>) -> Result<Option<GenericSection>>),
}

/// What a reader without the grant for query text gets from a saved capture. Whoever gets it sees it masked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentView {
    Masked,
    NeedsQueryGrant,
}

/// What the command that reads the archive offers, and under which name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Archive {
    NoRoute,
    /// The section and the rows that it was made from.
    Original(&'static str),
    /// Only the section, masked.
    Masked(&'static str),
}

impl Archive {
    pub const fn name(self) -> Option<&'static str> {
        match self {
            Self::NoRoute => None,
            Self::Original(name) | Self::Masked(name) => Some(name),
        }
    }
}

/// Who puts a saved read into words.
#[derive(Clone, Copy)]
pub enum Explain {
    Rows(fn(&LabelledRead<'_>) -> Result<GenericSection>),
    /// Its `DeclaredRead` checks and words the saved original.
    Declared,
}

/// Every column is required and every section is named, so a new one doesn't compile until it is described here.
pub const fn labelled(section: LabelledSection) -> &'static Labelled {
    match section {
        LabelledSection::SuspectPages => &Labelled {
            decl: &crate::suspect_pages::SECTION,
            slot: slot::SUSPECT_PAGES,
            dataset: DatasetFields::Native(MssqlDataset::SuspectPages),
            agent: AgentView::Masked,
            archive: Archive::NoRoute,
            attach: Attach::Refused,
            explain: Explain::Declared,
            in_scan: InScan::Rows(crate::suspect_pages::explain_scanned),
        },
        LabelledSection::ConfiguredLogRates => &Labelled {
            decl: &crate::configured_log_rates::SECTION,
            slot: slot::CONFIGURED_LOG_RATES,
            dataset: DatasetFields::Operational,
            agent: AgentView::Masked,
            archive: Archive::Original("configured-log-rates"),
            attach: Attach::Refused,
            explain: Explain::Rows(crate::configured_log_rates::explain_saved),
            in_scan: InScan::Rows(crate::configured_log_rates::explain_scanned),
        },
        LabelledSection::HyperscaleLogComponents => &Labelled {
            decl: &crate::resources::hyperscale_log_components::SECTION,
            slot: slot::HYPERSCALE_LOG_COMPONENTS,
            dataset: DatasetFields::Native(MssqlDataset::HyperscaleLogComponents),
            agent: AgentView::Masked,
            archive: Archive::Original("hyperscale-log-components"),
            attach: Attach::Allowed {
                scope: MeasurementScope::Database,
                option: "hyperscale-log-components-capture",
                help: catalog_key!("view.hyperscale_log_components.intake.observation"),
                shared: SharedRows::AsRead("Rates, a time and the IDs of replicas and files."),
            },
            explain: Explain::Rows(crate::resources::hyperscale_log_components::explain_saved),
            in_scan: InScan::Nothing,
        },
        LabelledSection::MemoryClerks => &Labelled {
            decl: &crate::resources::memory_clerks::report::SECTION,
            slot: slot::MEMORY_CLERKS,
            dataset: DatasetFields::Operational,
            agent: AgentView::Masked,
            archive: Archive::Original("memory-clerks"),
            attach: Attach::Allowed {
                scope: MeasurementScope::Server,
                option: "memory-clerks-capture",
                help: catalog_key!("collected.memory_clerks.intake.observation"),
                shared: SharedRows::AsRead("Sizes, and names that the server gives its own memory clerks."),
            },
            explain: Explain::Rows(crate::resources::memory_clerks::report::explain_saved),
            in_scan: InScan::Rows(crate::resources::memory_clerks::report::explain_scanned),
        },
        LabelledSection::TempdbMetadataMemory => &Labelled {
            decl: &crate::resources::tempdb_metadata_memory::report::SECTION,
            slot: slot::TEMPDB_METADATA_MEMORY,
            dataset: DatasetFields::Operational,
            agent: AgentView::Masked,
            archive: Archive::Original("tempdb-metadata-memory"),
            attach: Attach::Allowed {
                scope: MeasurementScope::Server,
                option: "tempdb-metadata-memory-capture",
                help: catalog_key!("view.tempdb_metadata_memory.intake.observation"),
                shared: SharedRows::AsRead("Sizes, times and the IDs of the server's own memory consumers."),
            },
            explain: Explain::Rows(crate::resources::tempdb_metadata_memory::report::explain_saved),
            in_scan: InScan::Nothing,
        },
        LabelledSection::PoolSettings => &Labelled {
            decl: &crate::resources::pool::settings::report::SECTION,
            slot: slot::POOL_SETTINGS,
            dataset: DatasetFields::Settings,
            agent: AgentView::Masked,
            archive: Archive::Masked("pool-settings"),
            attach: Attach::Allowed {
                scope: MeasurementScope::Pool,
                option: "pool-settings-capture",
                help: catalog_key!("view.pool_settings.intake.observation"),
                shared: SharedRows::AsRead("The pool's limits and the names of the pool and its databases."),
            },
            explain: Explain::Rows(crate::resources::pool::settings::report::explain_saved),
            in_scan: InScan::Nothing,
        },
    }
}

/// What a report may hold as a section of labels and values.
pub fn declarations() -> &'static [&'static GenericDecl] {
    static DECLARED: LazyLock<Vec<&'static GenericDecl>> =
        LazyLock::new(|| LabelledSection::ALL.iter().map(|&section| labelled(section).decl).collect());
    &DECLARED
}

/// One saved read, borrowed from its capture. Whoever builds it has checked the rows against the capture's receipt.
pub struct LabelledRead<'a> {
    pub context: NativeReadContext,
    /// Where the read ran, if that isn't the place it describes.
    pub execution: Option<&'a NativeReadContext>,
    pub coverage: &'a StateSourceCoverage,
    pub authority: Option<Authority<'a>>,
    /// The rows of the section's own source, each with its key.
    pub rows: Vec<(&'a str, LabelledRow<'a>)>,
    pub read_complete: bool,
}

/// What a scan read itself. Each section picks its own part.
pub struct ScannedRows<'a> {
    pub scan: SectionProvenance,
    /// The database the scan connected to, known even where its full identity isn't.
    pub database: &'a str,
    /// What the scan recorded about the section's source.
    pub outcome: Option<&'a SourceOutcome>,
    /// A saved read is attached too. Rows beside it would be counted twice.
    pub attached: bool,
    pub counters: &'a [NativeCounterSet],
    /// The limits, and whether they were read from the scan's own database.
    pub log_rates: Option<(&'a ConfiguredLogRateRead, Comparison)>,
    pub suspect_pages: Option<&'a SuspectPagesRead>,
}

/// A saved read that a scan carries.
pub enum AttachedRead<'a, Source, Row> {
    Samples(&'a CapturedSnapshotRead<Source, Row>),
    Settings(&'a RecordedRead<CapturedSnapshotRead<Source, SettingObservation>>),
}

/// What proves whom the rows of a shared read belong to.
#[derive(Clone, Copy)]
pub enum Authority<'a> {
    Pool(&'a MssqlPoolCurrentAuthority),
    Settings(&'a MssqlPoolSettingsMembership),
}

#[derive(Clone, Copy)]
pub enum LabelledRow<'a> {
    Counters(&'a NativeCounterSet),
    Setting(&'a SettingObservation),
    LogComponent(&'a HyperscaleLogComponent),
    LogRate(&'a ConfiguredLogRateLimits),
}

impl<'a> LabelledRead<'a> {
    /// The rows of the one kind that a section is made of. Another kind means the read isn't what it claims to be.
    pub(crate) fn rows_of<T>(&self, select: impl Fn(LabelledRow<'a>) -> Option<T>) -> Result<Vec<(&'a str, T)>> {
        self.rows
            .iter()
            .map(|&(key, row)| Some((key, select(row)?)))
            .collect::<Option<_>>()
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }

    pub(crate) fn counters(&self) -> Result<Vec<(&'a str, &'a NativeCounterSet)>> {
        self.rows_of(|row| if let LabelledRow::Counters(counters) = row { Some(counters) } else { None })
    }
}

impl<Request, Source, Row> MssqlFact<Request, Source, Row> {
    /// The fact as a row of labels and values, if it is one.
    pub fn labelled_row(&self) -> Option<LabelledRow<'_>> {
        match self {
            Self::HyperscaleLogComponent(point) => Some(LabelledRow::LogComponent(point)),
            Self::ConfiguredLogRateLimits(point) => Some(LabelledRow::LogRate(point)),
            _ => None,
        }
    }

    /// The section that a saved read belongs to, if the fact is one.
    pub fn attached_section(&self) -> Option<(LabelledSection, AttachedRead<'_, Source, Row>)> {
        match self {
            Self::Section { section, read } => Some((*section, AttachedRead::Samples(read))),
            Self::PoolSettings(read) => Some((LabelledSection::PoolSettings, AttachedRead::Settings(read))),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use ts_rs::TS;

    #[test]
    fn every_section_is_listed_once_and_has_a_title_a_source_and_a_place_of_its_own() {
        let listed =
            LabelledSection::ALL.iter().map(|section| serde_json::to_value(section).unwrap()).collect::<Vec<_>>();
        let declaration = LabelledSection::inline(&ts_rs::Config::default());
        let exported = declaration.split(" | ").map(|name| name.trim_matches('"').to_owned()).collect::<BTreeSet<_>>();
        assert_eq!(
            listed.iter().map(|name| name.as_str().unwrap().to_owned()).collect::<BTreeSet<_>>(),
            exported,
            "a section that isn't in `ALL` is never shown"
        );
        assert_eq!(listed.len(), exported.len());
        let ids = LabelledSection::ALL.iter().map(|&section| labelled(section).decl.id).collect::<BTreeSet<_>>();
        let sources =
            LabelledSection::ALL.iter().map(|&section| labelled(section).decl.source).collect::<BTreeSet<_>>();
        assert_eq!((ids.len(), sources.len()), (listed.len(), listed.len()));
    }
}
