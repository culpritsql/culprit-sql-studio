//! The sections that are only labels and values. One row of this table says all there is to say about one of them, so
//! that Core, the archive and the front doors never have to name it.

use culprit_check_kit::sections::GenericDecl;
use culprit_model::{GenericSection, Result, StateSourceCoverage, native_counters::NativeCounterSet};
use culprit_mssql_portable::capture::{LabelledSection, MssqlDataset};
use culprit_protocol::{CollectionStop, DatasetFields, NativeReadContext, settings::SettingObservation};
use std::sync::LazyLock;

use crate::{
    facts::MssqlFact,
    resources::{
        hyperscale_log_components::HyperscaleLogComponent,
        log_rates::ConfiguredLogRateLimits,
        pool::{MssqlPoolCurrentAuthority, settings::MssqlPoolSettingsMembership},
    },
};

pub struct Labelled {
    /// Its title, its source and the keys that its values may have.
    pub decl: &'static GenericDecl,
    /// The saved capture that holds its rows.
    pub dataset: DatasetFields<MssqlDataset>,
    pub agent: AgentView,
    pub archive: Archive,
    pub explain: Explain,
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
            dataset: DatasetFields::Native(MssqlDataset::SuspectPages),
            agent: AgentView::Masked,
            archive: Archive::NoRoute,
            explain: Explain::Declared,
        },
        LabelledSection::ConfiguredLogRates => &Labelled {
            decl: &crate::configured_log_rates::SECTION,
            dataset: DatasetFields::Operational,
            agent: AgentView::NeedsQueryGrant,
            archive: Archive::Original("configured-log-rates"),
            explain: Explain::Rows(crate::configured_log_rates::explain_saved),
        },
        LabelledSection::HyperscaleLogComponents => &Labelled {
            decl: &crate::resources::hyperscale_log_components::SECTION,
            dataset: DatasetFields::Native(MssqlDataset::HyperscaleLogComponents),
            agent: AgentView::NeedsQueryGrant,
            archive: Archive::Original("hyperscale-log-components"),
            explain: Explain::Rows(crate::resources::hyperscale_log_components::explain_saved),
        },
        LabelledSection::MemoryClerks => &Labelled {
            decl: &crate::resources::memory_clerks::report::SECTION,
            dataset: DatasetFields::Operational,
            agent: AgentView::NeedsQueryGrant,
            archive: Archive::Original("memory-clerks"),
            explain: Explain::Rows(crate::resources::memory_clerks::report::explain_saved),
        },
        LabelledSection::TempdbMetadataMemory => &Labelled {
            decl: &crate::resources::tempdb_metadata_memory::report::SECTION,
            dataset: DatasetFields::Operational,
            agent: AgentView::NeedsQueryGrant,
            archive: Archive::Original("tempdb-metadata-memory"),
            explain: Explain::Rows(crate::resources::tempdb_metadata_memory::report::explain_saved),
        },
        LabelledSection::PoolSettings => &Labelled {
            decl: &crate::resources::pool::settings::report::SECTION,
            dataset: DatasetFields::Settings,
            agent: AgentView::Masked,
            archive: Archive::Masked("pool-settings"),
            explain: Explain::Rows(crate::resources::pool::settings::report::explain_saved),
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
