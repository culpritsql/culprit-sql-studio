//! Which independent captures can be presented to a saved report. Authentication remains with the reader.
use crate::WarehousePrimary;
use culprit_model::{Result, error_detail::DeliveryProblem};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetainedBaseline {
    Compilation,
    CacheEntryMemory,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetainedDefinition {
    QueryStoreCompilation,
    QueryStoreRuntime,
    CachedStatement,
}

/// Each companion has one primary. A primary may admit more than one independent companion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Companion {
    Activity,
    Baseline(RetainedBaseline),
    Blocking,
    Definitions(RetainedDefinition),
}

impl Companion {
    pub fn primary(self) -> WarehousePrimary {
        match self {
            Self::Activity => WarehousePrimary::PageWaits,
            Self::Baseline(RetainedBaseline::Compilation)
            | Self::Definitions(RetainedDefinition::QueryStoreCompilation) => WarehousePrimary::QueryCompilation,
            Self::Baseline(RetainedBaseline::CacheEntryMemory) => WarehousePrimary::CacheEntryMemory,
            Self::Blocking => WarehousePrimary::MaintenanceProgress,
            Self::Definitions(RetainedDefinition::QueryStoreRuntime) => WarehousePrimary::QueryRuntime,
            Self::Definitions(RetainedDefinition::CachedStatement) => WarehousePrimary::CachedStatements,
        }
    }
}

impl RetainedDefinition {
    pub fn for_primary(primary: WarehousePrimary) -> Option<Self> {
        [Self::CachedStatement, Self::QueryStoreCompilation, Self::QueryStoreRuntime]
            .into_iter()
            .find(|kind| Companion::Definitions(*kind).primary() == primary)
    }

    pub fn is_query(self) -> bool {
        match self {
            Self::QueryStoreCompilation | Self::QueryStoreRuntime => true,
            Self::CachedStatement => false,
        }
    }
}

/// The same admission check applies before a reader opens any input and when a caller lends saved rows directly.
#[derive(Clone, Copy)]
pub struct ReportInputs<T> {
    pub activity: Option<T>,
    pub baseline: Option<T>,
    pub query_definitions: Option<T>,
    pub object_definitions: Option<T>,
}

impl<T> Default for ReportInputs<T> {
    fn default() -> Self {
        Self { activity: None, baseline: None, query_definitions: None, object_definitions: None }
    }
}

impl<T> ReportInputs<T> {
    /// Archive selection supplies a single definitions range. Its kind comes from the primary declaration.
    pub fn from_archive(
        primary: Option<WarehousePrimary>,
        activity: Option<T>,
        baseline: Option<T>,
        definitions: Option<T>,
    ) -> Result<Self> {
        let mut inputs = Self { activity, baseline, ..Self::default() };
        if let Some(definitions) = definitions {
            let kind = primary.and_then(RetainedDefinition::for_primary).ok_or_else(unsupported)?;
            if kind.is_query() {
                inputs.query_definitions = Some(definitions);
            } else {
                inputs.object_definitions = Some(definitions);
            }
        }
        inputs.check(primary)?;
        Ok(inputs)
    }

    pub fn check(&self, primary: Option<WarehousePrimary>) -> Result<()> {
        if self.activity.is_some() && primary != Some(Companion::Activity.primary()) {
            return Err(unsupported());
        }
        if self.baseline.is_some() {
            let matches = |kind| primary == Some(Companion::Baseline(kind).primary());
            if ![RetainedBaseline::Compilation, RetainedBaseline::CacheEntryMemory].into_iter().any(matches) {
                return Err(unsupported());
            }
        }
        let definitions = primary.and_then(RetainedDefinition::for_primary);
        if self.query_definitions.is_some() && !definitions.is_some_and(RetainedDefinition::is_query) {
            return Err(unsupported());
        }
        if self.object_definitions.is_some() && definitions != Some(RetainedDefinition::CachedStatement) {
            return Err(unsupported());
        }
        Ok(())
    }
}

fn unsupported() -> culprit_model::Error {
    DeliveryProblem::UnsupportedSchema.error()
}
