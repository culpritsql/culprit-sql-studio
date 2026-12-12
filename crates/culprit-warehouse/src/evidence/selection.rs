//! One declaration for selecting original families and their independent companion populations.
use super::Analysis;
use culprit_evidence::{analytical::evidence::EvidenceFamily, reader_contract::archive::ArchiveSource};
use culprit_model::{NativeIdentity, Result, error_detail::DeliveryProblem};
use culprit_protocol::WarehousePrimary;

pub struct ReadPlan {
    pub families: Vec<EvidenceFamily>,
    pub analysis: Option<Analysis>,
    pub population: Option<NativeIdentity>,
    pub companions: CompanionReadPlan,
}

#[derive(Default)]
pub struct CompanionReadPlan {
    pub activity: Option<String>,
    pub compilation_baseline: Option<String>,
    pub cache_baseline: Option<String>,
    pub blocking: Option<String>,
    pub definitions: Option<DefinitionRead>,
}

pub struct DefinitionRead {
    pub range: String,
    pub kind: RetainedDefinition,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetainedBaseline {
    Compilation,
    CacheEntryMemory,
}

impl RetainedBaseline {
    pub fn check_primary(self, source: &impl ArchiveSource) -> Result<()> {
        check_primary(
            source,
            match self {
                Self::Compilation => WarehousePrimary::QueryCompilation,
                Self::CacheEntryMemory => WarehousePrimary::CacheEntryMemory,
            },
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetainedDefinition {
    QueryStoreCompilation,
    QueryStoreRuntime,
    CachedStatement,
}

impl RetainedDefinition {
    pub fn for_analysis(analysis: Analysis) -> Option<Self> {
        match analysis {
            Analysis::Compilation => Some(Self::QueryStoreCompilation),
            Analysis::PageServerReads => Some(Self::QueryStoreRuntime),
            Analysis::CompletedSpills => Some(Self::CachedStatement),
            _ => None,
        }
    }

    pub fn family(self) -> EvidenceFamily {
        match self {
            Self::QueryStoreCompilation | Self::QueryStoreRuntime => EvidenceFamily::QueryDefinitions,
            Self::CachedStatement => EvidenceFamily::ObjectDefinitions,
        }
    }

    pub fn check_primary(self, source: &impl ArchiveSource) -> Result<()> {
        check_primary(
            source,
            match self {
                Self::QueryStoreCompilation => WarehousePrimary::QueryCompilation,
                Self::QueryStoreRuntime => WarehousePrimary::QueryRuntime,
                Self::CachedStatement => WarehousePrimary::CachedStatements,
            },
        )
    }
}

pub(crate) fn check_primary(source: &impl ArchiveSource, required: WarehousePrimary) -> Result<()> {
    if source.companion_primary() == Some(required) { Ok(()) } else { Err(DeliveryProblem::UnsupportedSchema.error()) }
}
