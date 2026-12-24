//! ReplicaID names only the connected Hyperscale member. A role, logical database GUID or routed endpoint is
//! never a substitute. NULL retains the native unsupported/unavailable distinction as unknown identity.
use crate::{
    authority::native_guid,
    row::{NativeRow, invalid_data, optional_text},
};
use culprit_model::{Result, SharedResourceKind};
use culprit_protocol::{CollectionTarget, SourcePartition};

pub(crate) const LOGICAL_DATABASE: &str = "azure-sql-logical-database";
pub(crate) const HYPERSCALE_REPLICA: &str = "azure-sql-hyperscale-replica";

/// Match the native replica to its logical database. The enclosing capture
/// verifies the member and process epoch before this identity can be used.
pub(crate) fn hyperscale_id<'a>(target: &CollectionTarget, partition: &'a SourcePartition) -> Option<&'a str> {
    let database = target.database()?;
    let SourcePartition::InstanceLocal { member: Some(member), .. } = partition else { return None };
    (database.engine == crate::ID
        && member.kind == SharedResourceKind::Node
        && database.incarnation.as_ref() == Some(&member.namespace.id)
        && member.namespace.qualifiers.get("kind").is_some_and(|kind| kind == LOGICAL_DATABASE)
        && member.native.qualifiers.get("kind").is_some_and(|kind| kind == HYPERSCALE_REPLICA)
        && native_guid(&member.native.id))
    .then_some(member.native.id.as_str())
}

pub const ID_EXPRESSION: &str = "CONVERT(varchar(36),TRY_CONVERT(uniqueidentifier,CONVERT(nvarchar(128),DATABASEPROPERTYEX(DB_NAME(),'ReplicaID'))))";

pub fn id(row: &NativeRow, column: &str) -> Result<Option<String>> {
    let value = optional_text(row, column)?;
    if value.as_deref().is_some_and(|value| !native_guid(value)) {
        return Err(invalid_data());
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::{NativeRow as Rec, Val};

    #[test]
    fn native_replica_ids_preserve_unknown_and_reject_role_endpoint_and_zero_guid_substitutes() {
        for value in [Val::Null, Val::Text("91487244-730d-4b83-8e49-d482241c7288".into())] {
            let row = Rec::of(&[("replica_id", value.clone())]);
            let expected = match value {
                Val::Null => None,
                Val::Text(value) => Some(value),
                _ => unreachable!(),
            };
            assert_eq!(id(&row, "replica_id").unwrap(), expected);
        }
        for value in [
            "READ_ONLY",
            "secondary",
            "myserver.database.windows.net",
            "00000000-0000-0000-0000-000000000000",
            "91487244-730d-4b83-8e49-d482241c7288truncated",
        ] {
            assert!(id(&Rec::of(&[("replica_id", Val::Text(value.into()))]), "replica_id").is_err());
        }
    }
}
