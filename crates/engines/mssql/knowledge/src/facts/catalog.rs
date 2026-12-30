//! Which dataset a row belongs to, and what the archive needs to know about a definition.
use super::MssqlFact;
use crate::dataset::MssqlDataset;
use crate::reads::AnyRow;
use culprit_model::{Result, error_detail::CollectionStop};
use culprit_mssql_portable::reports::statements::RowName;
use culprit_protocol::{
    DatasetFields, TelemetryStream,
    activity::{ActivityLock, RequestPoint, RequestSession},
};

impl<Request, Source, Row> MssqlFact<Request, Source, Row> {
    pub fn catalog_dataset(&self) -> Option<DatasetFields<MssqlDataset>> {
        self.only_dataset().filter(DatasetFields::is_catalog)
    }

    /// The dataset whose captures alone hold this row.
    pub(crate) fn only_dataset(&self) -> Option<DatasetFields<MssqlDataset>> {
        self.declared_read().map(|read| read.dataset())
    }

    fn is_a_definition(&self) -> bool {
        self.declared_read().is_some_and(|read| read.stream() == TelemetryStream::ObjectDefinitions)
    }

    /// Retained structural assessments do not consume native operation counters.
    pub fn retained_catalog_dataset<D>(&self) -> Option<DatasetFields<D>> {
        self.catalog_dataset()?.try_map_native(|_| None)
    }
}

impl<Session: RequestSession, Lock: ActivityLock, Source, Row> MssqlFact<RequestPoint<Session, Lock>, Source, Row> {
    /// The row of a declared read, if the archive takes it as a sample, or if it takes it as a definition. Nobody can save
    /// it as the other one.
    pub(super) fn sample_row(&self) -> Option<&dyn AnyRow> {
        self.read_row().filter(|_| !self.is_a_definition())
    }

    fn definition_row(&self) -> Option<&dyn AnyRow> {
        self.read_row().filter(|_| self.is_a_definition())
    }

    pub fn definition_key(&self) -> Result<String> {
        if let Some(row) = self.definition_row() {
            return row.row_key();
        }
        match self {
            Self::MssqlCachedDefinition(definition) => definition.context.identity.row_name().map(RowName::into_text),
            Self::MssqlRetainedPlan(definition) => definition.context.identity.row_name().map(RowName::into_text),
            Self::MssqlStatementPlan(named) => named.key(),
            _ => Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error())),
        }
    }
    pub fn is_valid_definition(&self) -> bool {
        if let Some(row) = self.definition_row() {
            return row.is_valid_row();
        }
        match self {
            Self::MssqlCachedDefinition(definition) => definition.is_valid(),
            Self::MssqlRetainedPlan(definition) => definition.is_valid(),
            Self::MssqlStatementPlan(named) => named.is_valid(),
            _ => false,
        }
    }
    pub fn redact_definition(&mut self, grammar: &culprit_model::GrammarProfile) -> Result<()> {
        if self.is_a_definition()
            && let Some(row) = self.read_row_mut()
        {
            row.mask_texts(grammar);
            return Ok(());
        }
        match self {
            Self::MssqlCachedDefinition(definition) => definition.redact(),
            Self::MssqlRetainedPlan(definition) => definition.redact(),
            Self::MssqlStatementPlan(named) => named.redact(),
            _ => return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error())),
        }
        Ok(())
    }
}
