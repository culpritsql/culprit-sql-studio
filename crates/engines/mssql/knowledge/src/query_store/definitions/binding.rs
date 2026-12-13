//! Select statements by Query Store incarnation and original database namespace.
//! The caller authenticates each capture and its canonical rows before handing over the borrowed evidence.

use crate::query_store::identity::{
    query_store_database_namespace, query_store_query_identity_is_complete, query_store_query_incarnation_key,
};
use culprit_model::{
    Error, NativeQueryIdentity, Result, error_detail::CollectionStop, locate_error, plan::DefinitionPayload,
    workload::StatementOrigin,
};
use culprit_mssql_portable::reports::compilation::{
    QueryStoreDefinitionNamespace, QueryStoreDefinitionRead, QueryStoreStatementBinding,
};
use culprit_protocol::{CollectionTarget, DiagnosticEvidenceRef, NativeReadContext, SourcePartition, TelemetryStream};
use std::collections::{BTreeMap, BTreeSet};

// The existing bounded referenced-definition population; overflow never selects a shortened roster.
pub const MAX_DEFINITION_RECORDS: usize = 10_000;

#[derive(Clone, Copy)]
pub struct DefinitionRow<'a> {
    pub reference: &'a DiagnosticEvidenceRef,
    pub identity: &'a NativeQueryIdentity,
    pub id: &'a str,
    pub sql: &'a DefinitionPayload,
    pub origin: StatementOrigin,
    pub monitoring_template_id: Option<&'a str>,
}

/// A runtime history interval never supplies an acquisition clock for compiler observations.
pub enum StatementScope<'a> {
    Compiler(Option<&'a NativeReadContext>),
    History { target: &'a CollectionTarget, partition: &'a SourcePartition, same_capture: bool },
}

impl StatementScope<'_> {
    fn namespace(&self) -> Result<Option<String>> {
        match self {
            Self::Compiler(None) => Ok(None),
            Self::Compiler(Some(context)) => {
                if !context.is_valid() {
                    return Err(locate_error!(invalid()));
                }
                namespace(&context.target, &context.partition)
            }
            Self::History { target, partition, .. } => namespace(target, partition),
        }
    }
}

pub struct DefinitionIndex<'a> {
    report: QueryStoreDefinitionRead,
    same_capture: bool,
    rows: BTreeMap<String, DefinitionRow<'a>>,
}

impl<'a> DefinitionIndex<'a> {
    pub fn bind(
        original: StatementScope<'_>,
        target: &CollectionTarget,
        partition: &SourcePartition,
        selected_rows: u32,
        read_complete: bool,
        rows: impl ExactSizeIterator<Item = Result<DefinitionRow<'a>>>,
    ) -> Result<Self> {
        let observed_rows = rows.len();
        if observed_rows > MAX_DEFINITION_RECORDS
            || observed_rows > selected_rows as usize
            || read_complete && observed_rows != selected_rows as usize
        {
            return Err(locate_error!(invalid()));
        }
        let namespace = match (original.namespace()?, namespace(target, partition)?) {
            (Some(left), Some(right)) if left == right => QueryStoreDefinitionNamespace::Matched,
            (Some(_), Some(_)) => QueryStoreDefinitionNamespace::Changed,
            _ => QueryStoreDefinitionNamespace::Unverified,
        };
        let same_capture = matches!(original, StatementScope::History { same_capture: true, .. });
        let mut statements = BTreeMap::new();
        let mut records = BTreeSet::new();
        let mut ordinals = BTreeSet::new();
        for row in rows {
            let row = row?;
            if row.reference.stream != TelemetryStream::QueryDefinitions
                || row.reference.row_ordinal >= selected_rows
                || !records.insert(&row.reference.record_id)
                || !ordinals.insert(row.reference.row_ordinal)
                || statements.len() == observed_rows
            {
                return Err(locate_error!(invalid()));
            }
            let key = query_store_query_incarnation_key(row.identity)?;
            if statements.insert(key, row).is_some() {
                return Err(locate_error!(invalid()));
            }
        }
        if statements.len() != observed_rows {
            return Err(locate_error!(invalid()));
        }
        Ok(Self {
            report: QueryStoreDefinitionRead {
                namespace,
                selected_rows,
                observed_rows: observed_rows as u32,
                read_complete,
            },
            same_capture,
            rows: statements,
        })
    }

    pub fn shares_original_capture(&self) -> bool {
        self.same_capture
    }

    pub fn report(&self) -> QueryStoreDefinitionRead {
        self.report.clone()
    }

    pub(in crate::query_store) fn resolve(
        &self,
        identity: Option<&NativeQueryIdentity>,
        recorded_definition_id: Option<&str>,
    ) -> Result<DefinitionBinding<'a>> {
        let Some(identity) = identity.filter(|identity| query_store_query_identity_is_complete(identity)) else {
            return Ok(DefinitionBinding::IdentityUnavailable);
        };
        if self.same_capture {
            if recorded_definition_id.is_none() {
                return Ok(DefinitionBinding::IdentityUnavailable);
            }
        } else {
            match self.report.namespace {
                QueryStoreDefinitionNamespace::Unverified => return Ok(DefinitionBinding::SourceUnverified),
                QueryStoreDefinitionNamespace::Changed => return Ok(DefinitionBinding::SourceChanged),
                QueryStoreDefinitionNamespace::Matched => (),
            }
        }
        let Ok(key) = query_store_query_incarnation_key(identity) else {
            return Ok(DefinitionBinding::IdentityUnavailable);
        };
        Ok(match self.rows.get(&key) {
            Some(row) if self.same_capture => {
                if recorded_definition_id != Some(row.id) {
                    return Err(locate_error!(invalid()));
                }
                DefinitionBinding::Captured(*row)
            }
            Some(row) => DefinitionBinding::Matched(*row),
            None => DefinitionBinding::NotObserved,
        })
    }
}

pub(in crate::query_store) enum DefinitionBinding<'a> {
    Captured(DefinitionRow<'a>),
    Matched(DefinitionRow<'a>),
    NotObserved,
    SourceUnverified,
    SourceChanged,
    IdentityUnavailable,
}
impl<'a> DefinitionBinding<'a> {
    pub(in crate::query_store) fn definition(&self) -> Option<&DefinitionRow<'a>> {
        match self {
            Self::Captured(row) | Self::Matched(row) => Some(row),
            _ => None,
        }
    }

    pub(in crate::query_store) fn state(&self) -> QueryStoreStatementBinding {
        match self {
            Self::Captured(_) => QueryStoreStatementBinding::Captured,
            Self::Matched(_) => QueryStoreStatementBinding::Matched,
            Self::NotObserved => QueryStoreStatementBinding::NotObserved,
            Self::SourceUnverified => QueryStoreStatementBinding::SourceUnverified,
            Self::SourceChanged => QueryStoreStatementBinding::SourceChanged,
            Self::IdentityUnavailable => QueryStoreStatementBinding::IdentityUnavailable,
        }
    }
}

fn namespace(target: &CollectionTarget, partition: &SourcePartition) -> Result<Option<String>> {
    if target.engine() != crate::ID || target.database().is_none() || *partition != SourcePartition::Target {
        return Err(locate_error!(invalid()));
    }
    Ok(query_store_database_namespace(target, partition))
}
fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
