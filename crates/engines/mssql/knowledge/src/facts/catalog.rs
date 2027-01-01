//! Which dataset a row belongs to, and what the archive needs to know about a definition.
use super::MssqlFact;
use crate::dataset::MssqlDataset;
use crate::reads::{AnyRow, RowsOfReads};
use culprit_model::{Result, error_detail::CollectionStop};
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
        self.read_stream() == Some(TelemetryStream::ObjectDefinitions)
    }

    /// Retained structural assessments do not consume native operation counters.
    pub fn retained_catalog_dataset<D>(&self) -> Option<DatasetFields<D>> {
        self.catalog_dataset()?.try_map_native(|_| None)
    }
}

impl<Session: RequestSession, Lock: ActivityLock, Source, Row> MssqlFact<RequestPoint<Session, Lock>, Source, Row> {
    /// The row of a declared read, if the archive takes it as a sample, or if it takes it as a definition. Nobody can save
    /// it as the other one, and what a database says of its tuning is neither.
    pub(super) fn sample_row(&self) -> Option<&dyn AnyRow> {
        self.read_row().filter(|_| !self.is_a_definition() && self.tuning_evidence().is_none())
    }

    fn definition_row(&self) -> Option<&dyn AnyRow> {
        self.read_row().filter(|_| self.is_a_definition())
    }

    pub fn definition_key(&self) -> Result<String> {
        match self.definition_row() {
            Some(row) => row.row_key(),
            None => Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error())),
        }
    }
    pub fn is_valid_definition(&self) -> bool {
        self.definition_row().is_some_and(|row| row.is_valid_row())
    }
    pub fn redact_definition(&mut self, grammar: &culprit_model::GrammarProfile) -> Result<()> {
        if self.is_a_definition()
            && let Some(row) = self.read_row_mut()
        {
            row.mask_texts(grammar);
            return Ok(());
        }
        Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }
}
