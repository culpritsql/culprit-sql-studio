//! Whose query IDs a history has.
use super::QueryHistoryDescription;
use crate::{CollectionTarget, diagnostic_scope::DiagnosticScope, valid_key};
use culprit_model::error::SourceRefusal;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Which state of its database the query IDs of a history belong to. That is all it says: a reset of the totals leaves
/// this as it is. So does a source that empties its history and numbers its queries anew, and there the hash and the
/// first compile time of a query tell it apart from an earlier one.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum QueryIdGeneration {
    /// The target has an ID of its own that changes with a restore, or with a new database of the same name.
    InTarget,
    /// What the server calls this state of the database.
    Known { id: String },
    /// The numbers of the history count. But whether an earlier one is about the same queries isn't known.
    Unknown { refusal: Option<SourceRefusal> },
}

/// Two histories with the same owner call a query by the same ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryIdOwner {
    /// The ID of the target.
    pub database: String,
    /// `None` if the ID of the target says it already.
    pub generation: Option<String>,
}

impl QueryIdGeneration {
    /// `None` when nobody knows it.
    pub fn owner(&self, target: &CollectionTarget) -> Option<QueryIdOwner> {
        let generation = match self {
            Self::InTarget if target.database()?.incarnation.as_ref().is_some_and(|id| !id.is_empty()) => None,
            Self::Known { id } if target.database().is_some() => Some(id.clone()),
            _ => return None,
        };
        Some(QueryIdOwner { database: target.telemetry_id().ok()?, generation })
    }

    /// The one that an incident of a history was opened for.
    pub fn of_scope<Source>(scope: &DiagnosticScope<Source>) -> Self {
        scope.native_epoch.as_ref().map_or(Self::InTarget, |id| Self::Known { id: id.clone() })
    }

    /// What an incident is tied to beside its target.
    pub fn id(&self) -> Option<&str> {
        match self {
            Self::Known { id } => Some(id),
            Self::InTarget | Self::Unknown { .. } => None,
        }
    }

    pub(super) fn is_valid(&self) -> bool {
        self.id().is_none_or(valid_key)
    }
}

impl QueryHistoryDescription {
    pub fn query_id_owner(&self, target: &CollectionTarget) -> Option<QueryIdOwner> {
        self.query_ids.owner(target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{DatabaseIdentity, EngineId};

    #[test]
    fn a_name_alone_never_says_whose_query_ids_these_are() {
        let database = |incarnation: Option<&str>| {
            let engine = EngineId::from_static("fixture-engine");
            let mut database = DatabaseIdentity::server(engine, "shop", "db.internal", 1433, None);
            database.incarnation = incarnation.map(str::to_owned);
            CollectionTarget::Database(database)
        };
        let known = |id: &str| QueryIdGeneration::Known { id: id.into() };
        let (named, own) = (database(None), database(Some("its-own-id")));
        assert_eq!(QueryIdGeneration::InTarget.owner(&named), None);
        assert_eq!(QueryIdGeneration::Unknown { refusal: None }.owner(&own), None);
        assert_eq!(QueryIdGeneration::InTarget.owner(&own).unwrap().generation, None);

        let before = known("before the restore").owner(&named).unwrap();
        let after = known("after the restore").owner(&named).unwrap();
        assert_eq!(before.database, after.database, "it still is the database of that name");
        assert_ne!(before, after);
        assert_eq!(known("before the restore").owner(&named), Some(before));
        assert!(known("before").is_valid() && !known("").is_valid());
    }
}
