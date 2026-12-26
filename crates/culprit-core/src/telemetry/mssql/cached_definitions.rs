//! Lend the original observation to the SQL Server cache owner.
use crate::telemetry::{
    CollectionDescription, NativeDataset, ObjectDefinitionFact, PagedCaptureHeader, SnapshotCaptureHeader,
    SourceObservation, SourceReadQuestion,
};
use culprit_mssql::plan_cache::definitions::scope::{DefinitionCapture, OriginalDefinitions};
use culprit_mssql::plan_capture::StoredStatement;
use culprit_protocol::own_cached_statements::OwnCachedStatements as _;

impl OriginalDefinitions for CollectionDescription {
    fn definition_capture(&self) -> Option<DefinitionCapture<'_>> {
        let (dataset, observed_from, observed_until) = match &self.observation {
            SourceObservation::Snapshot { snapshot, header: None, scope: None }
            | SourceObservation::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::SourceRead(_)),
                scope: Some(_),
            } => (snapshot.dataset, snapshot.observed_from.as_str(), Some(snapshot.observed_until.as_str())),
            SourceObservation::PagedSnapshot { snapshot, header: None, scope: None }
            | SourceObservation::PagedSnapshot {
                snapshot,
                header: Some(PagedCaptureHeader::SourceRead(_)),
                scope: Some(_),
            } => (snapshot.dataset, snapshot.observed_from.as_str(), None),
            _ => return None,
        };
        let focus = if let Some(execution) = self.observation.execution_context() {
            let SourceReadQuestion::Mssql(question) = self.observation.source_read_question()? else { return None };
            if !self.partition_is_consistent() {
                return None;
            }
            Some((question, execution))
        } else {
            None
        };
        Some(DefinitionCapture {
            dataset: dataset.try_map_native(NativeDataset::mssql)?,
            target: &self.target,
            partition: &self.partition,
            observed_from,
            observed_until,
            focus,
        })
    }
}

impl ObjectDefinitionFact {
    pub fn native_plan_proofs_match(&self, source: &CollectionDescription) -> bool {
        self.stored_mssql_statement(source).is_ok()
    }

    pub(crate) fn stored_mssql_statement(
        &self,
        source: &CollectionDescription,
    ) -> culprit_model::Result<Option<StoredStatement<'_>>> {
        match self {
            Self::Engine(crate::facts::EngineFact::Mssql(row)) => row.cached_statement(source),
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod parameter_context;
#[cfg(test)]
mod relational_inputs;
#[cfg(test)]
mod retained_tests;
#[cfg(test)]
mod type_schema;
