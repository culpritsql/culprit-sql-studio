//! One admission owner for original table and index catalog interpretations; it never reads a connection.

use culprit_mssql::catalog::indexes::mssql_index_rows_are_consistent;

use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{NativeReadContext, SourcePartition};
mod table_configuration;
pub use table_configuration::{
    full_text_for_tables, full_text_from_original, temporal_for_tables, temporal_from_original,
};

use crate::telemetry::*;
use culprit_model::coverage::SourceOutcome;
use culprit_model::{Result, locate_error};
pub struct MssqlCatalogEvidence<'a> {
    pub description: &'a CollectionDescription,
    pub observations: &'a [&'a crate::Observation],
    pub source: &'a SourceOutcome,
    pub read_complete: bool,
}
impl MssqlCatalogEvidence<'_> {
    pub(crate) fn validate(&self, expected: SnapshotDataset) -> Result<NativeReadContext> {
        let expected_source = match expected {
            SnapshotDataset::Tables => culprit_model::coverage::sources::TABLES,
            SnapshotDataset::Indexes => culprit_model::coverage::sources::INDEXES,
            _ => return Err(locate_error!(invalid())),
        };
        let native = self.description.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
        let context = self.description.snapshot_read_context()?;
        let [coverage] = native.sources.as_slice() else { return Err(locate_error!(invalid())) };
        if native.dataset != expected
            || context.target.engine() != culprit_portable_roster::engine_ids::MSSQL
            || context.target.database().is_none()
            || !matches!(context.partition, SourcePartition::Target)
            || coverage.source != expected_source
            || *self.source.source != *coverage.source
            || self.observations.len() > coverage.records as usize
            || self.read_complete && self.observations.len() != coverage.records as usize
            || !super::source_coverage::consistent_source(
                Some(self.source),
                self.observations.iter().map(|row| row.source.as_str()),
            )
        {
            return Err(locate_error!(invalid()));
        }
        let mut database_id = None;
        let mut keys = std::collections::BTreeSet::new();
        for row in self.observations {
            let typed = matches!(
                (expected, &row.body),
                (
                    SnapshotDataset::Tables,
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::MssqlTable(_)
                    ))
                ) | (
                    SnapshotDataset::Indexes,
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::MssqlIndex(_)
                    ))
                )
            );
            let row_database = match &row.body {
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlTable(table),
                )) => Some(table.identity.database_id),
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlIndex(index),
                )) => Some(index.parent_object.database_id),
                _ => None,
            };
            let Some(row_database) = row_database else { return Err(locate_error!(invalid())) };
            if database_id.replace(row_database).is_some_and(|before| before != row_database) {
                return Err(locate_error!(invalid()));
            }
            if !typed || !row.is_valid() || !keys.insert(&row.key) {
                return Err(locate_error!(invalid()));
            }
        }
        if expected == SnapshotDataset::Indexes
            && !mssql_index_rows_are_consistent(self.observations.iter().filter_map(|row| match &row.body {
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlIndex(index),
                )) => Some(index.as_ref()),
                _ => None,
            }))
        {
            return Err(locate_error!(invalid()));
        }
        Ok(context)
    }
}
fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

/// Original coverage is interpreted once; families retain their own user-facing qualifications.
pub(super) fn original_outcome(
    read: &CapturedOperationalRead,
    partial: culprit_model::i18n::Message,
    error: impl Fn(culprit_model::error::ErrorCode) -> culprit_model::i18n::Message,
) -> Result<SourceOutcome> {
    if !read.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let native = read.description.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    let [coverage] = native.sources.as_slice() else { return Err(locate_error!(invalid())) };
    let missing = !read.read_complete || read.observations.len() != coverage.records as usize;
    Ok(SourceOutcome {
        source: coverage.source_id()?,
        state: if missing { culprit_model::coverage::SourceState::Partial } else { coverage.state },
        reason: (if missing {
            Some(partial.render())
        } else {
            coverage
                .stopped
                .map(|stop| stop.error().message)
                .or_else(|| coverage.error_code.map(|code| error(code).render()))
        })
        .map(culprit_model::LocalizedText::raw),
    })
}
