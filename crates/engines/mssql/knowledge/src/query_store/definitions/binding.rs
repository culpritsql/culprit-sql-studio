//! Select statements by Query Store incarnation and original database namespace.
//! The caller authenticates each capture and its canonical rows before handing over the borrowed evidence.

use crate::{
    dataset::is_about_the_database,
    query_store::identity::{
        query_store_owner, query_store_query_identity_is_complete, query_store_query_incarnation_key,
    },
};
use culprit_model::{Error, NativeQueryIdentity, Result, error_detail::CollectionStop, locate_error};
use culprit_mssql_portable::reports::compilation::{
    QueryStoreDefinitionNamespace, QueryStoreDefinitionRead, QueryStoreStatementBinding,
};
use culprit_protocol::{
    CollectionTarget, NativeReadContext, QueryIdGeneration, QueryIdOwner, SourcePartition,
    captured_snapshot::{
        CapturedReadRef,
        history::{
            HistoryScope, HistorySource,
            definitions::{QueryDefinitionEvidence, ReferencedQueryDefinition},
        },
    },
    query_definitions::{DefinitionSource, QueryDefinition},
};
use std::collections::BTreeMap;

// The existing bounded referenced-definition population; overflow never selects a shortened roster.
pub const MAX_DEFINITION_RECORDS: usize = 10_000;

pub(crate) struct DefinitionIndex<'a> {
    report: QueryStoreDefinitionRead,
    same_capture: bool,
    rows: BTreeMap<String, &'a ReferencedQueryDefinition<'a>>,
}

impl<'a> DefinitionIndex<'a> {
    pub(in crate::query_store) fn for_compiler<S>(
        input: QueryDefinitionEvidence<'a, S>,
        context: Option<&NativeReadContext>,
    ) -> Result<Self>
    where
        S: HistorySource + DefinitionSource,
        S::Record: From<&'a QueryDefinition>,
    {
        let original = match context {
            Some(context) if context.is_valid() => {
                owner(&context.target, &context.partition, &QueryIdGeneration::InTarget)?
            }
            Some(_) => return Err(locate_error!(invalid())),
            None => None,
        };
        Self::bind(input, original, false)
    }

    pub(in crate::query_store) fn for_history<S>(
        input: QueryDefinitionEvidence<'a, S>,
        source: &S,
        read: &CapturedReadRef,
        scope: &HistoryScope<'_>,
    ) -> Result<Self>
    where
        S: HistorySource + DefinitionSource + PartialEq,
        S::Record: From<&'a QueryDefinition>,
    {
        let same_capture = input.shares_capture_with(source, read)?;
        Self::bind(input, owner_of(scope)?, same_capture)
    }

    fn bind<S>(
        input: QueryDefinitionEvidence<'a, S>,
        original: Option<QueryIdOwner>,
        same_capture: bool,
    ) -> Result<Self>
    where
        S: HistorySource + DefinitionSource,
        S::Record: From<&'a QueryDefinition>,
    {
        if input.rows.len() > MAX_DEFINITION_RECORDS {
            return Err(locate_error!(invalid()));
        }
        let scope = input.checked_scope()?;
        let namespace = match (original, owner_of(&scope)?) {
            (Some(left), Some(right)) if left == right => QueryStoreDefinitionNamespace::Matched,
            (Some(_), Some(_)) => QueryStoreDefinitionNamespace::Changed,
            _ => QueryStoreDefinitionNamespace::Unverified,
        };
        let mut statements = BTreeMap::new();
        for row in input.rows {
            let key = query_store_query_incarnation_key(&row.definition.identity)?;
            if statements.insert(key, row).is_some() {
                return Err(locate_error!(invalid()));
            }
        }
        Ok(Self {
            report: QueryStoreDefinitionRead {
                namespace,
                selected_rows: input.selected_rows,
                observed_rows: input.rows.len() as u32,
                read_complete: input.read_complete,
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
                if recorded_definition_id != Some(row.definition.id.as_str()) {
                    return Err(locate_error!(invalid()));
                }
                DefinitionBinding::Captured(row)
            }
            Some(row) => DefinitionBinding::Matched(row),
            None => DefinitionBinding::NotObserved,
        })
    }
}

pub(in crate::query_store) enum DefinitionBinding<'a> {
    Captured(&'a ReferencedQueryDefinition<'a>),
    Matched(&'a ReferencedQueryDefinition<'a>),
    NotObserved,
    SourceUnverified,
    SourceChanged,
    IdentityUnavailable,
}
impl<'a> DefinitionBinding<'a> {
    pub(in crate::query_store) fn definition(&self) -> Option<&'a ReferencedQueryDefinition<'a>> {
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

fn owner_of(scope: &HistoryScope<'_>) -> Result<Option<QueryIdOwner>> {
    owner(scope.target, scope.partition, &scope.history.query_ids)
}

fn owner(
    target: &CollectionTarget,
    partition: &SourcePartition,
    query_ids: &QueryIdGeneration,
) -> Result<Option<QueryIdOwner>> {
    if target.database().is_none() || !is_about_the_database(target, partition) {
        return Err(locate_error!(invalid()));
    }
    Ok(query_store_owner(target, partition, query_ids))
}
fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{DatabaseIdentity, EngineId, NativeIdentity, SharedResourceIdentity, SharedResourceKind};

    #[test]
    fn statements_are_looked_up_only_in_the_query_store_of_one_database() {
        let database = |engine, incarnation: Option<&str>| {
            let mut database = DatabaseIdentity::server(engine, "shop", "sql.internal", 1433, None);
            database.incarnation = incarnation.map(str::to_owned);
            CollectionTarget::Database(database)
        };
        let namespace = |target: &_, partition: &_| owner(target, partition, &QueryIdGeneration::InTarget);
        let own = database(crate::ID, Some("restored-once"));
        assert!(namespace(&own, &SourcePartition::Target).unwrap().is_some());
        let unknown = database(crate::ID, None);
        assert_eq!(namespace(&unknown, &SourcePartition::Target).unwrap(), None, "it may have been restored since");
        let state = |id: &str| {
            owner(&unknown, &SourcePartition::Target, &QueryIdGeneration::Known { id: id.into() }).unwrap().unwrap()
        };
        assert_eq!(state("before"), state("before"));
        assert_ne!(state("before"), state("after a restore"));

        let another = database(EngineId::from_static("other-engine"), Some("restored-once"));
        assert!(namespace(&another, &SourcePartition::Target).is_err());
        let one_server = SourcePartition::InstanceLocal { member: None, epoch: None };
        assert!(namespace(&own, &one_server).is_err());
        let instance = CollectionTarget::Shared(SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("machine"),
            native: NativeIdentity::new("instance"),
        });
        assert!(namespace(&instance, &SourcePartition::Target).is_err());
    }
}
