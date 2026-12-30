//! ReplicaID names only the connected Hyperscale member. A role, logical database GUID or routed endpoint is
//! never a substitute for it. The other tiers have no ReplicaID. There the writable copy of a database is one member
//! and its readable copies are another. Only the start of their process tells two readable copies apart, so every
//! comparison needs that too.
use crate::{
    authority::native_guid,
    row::{NativeRow, invalid_data, optional_text},
};
use culprit_model::{NativeIdentity, Result, SharedResourceKind};
use culprit_protocol::{CollectionTarget, SourcePartition};

pub(crate) const LOGICAL_DATABASE: &str = "azure-sql-logical-database";
pub(crate) const HYPERSCALE_REPLICA: &str = "azure-sql-hyperscale-replica";
pub(crate) const DATABASE_COMPUTE: &str = "azure-sql-database-compute";

/// The member that answers for this copy of the database, if SQL Server said enough to tell it from the others.
pub(crate) fn member(
    replica_id: Option<&str>,
    database_edition: Option<&str>,
    writable: Option<bool>,
) -> Option<NativeIdentity> {
    if let Some(id) = replica_id {
        return Some(NativeIdentity::new(id).qualified("kind", HYPERSCALE_REPLICA));
    }
    if !database_edition.is_some_and(crate::platform::tier_without_replica_id) {
        return None;
    }
    let updateability = if writable? { "READ_WRITE" } else { "READ_ONLY" };
    Some(NativeIdentity::new(updateability).qualified("kind", DATABASE_COMPUTE))
}

/// Match the native replica to its logical database. The enclosing capture
/// verifies the member and process epoch before this identity can be used.
pub(crate) fn hyperscale_id<'a>(target: &CollectionTarget, partition: &'a SourcePartition) -> Option<&'a str> {
    database_member(target, partition, HYPERSCALE_REPLICA).filter(|id| native_guid(id))
}

/// Whether this copy is the one that takes the writes of its Hyperscale database. No other one does at the same time:
/// "Only the primary compute replica accepts read/write requests."
/// <https://learn.microsoft.com/en-us/azure/azure-sql/database/service-tier-hyperscale-frequently-asked-questions-faq>
/// When another one takes over, nothing goes on in the one before, whether it wrote or only read. Microsoft describes
/// "active connections being dropped" during a failover
/// (<https://learn.microsoft.com/en-us/azure/azure-sql/database/service-tier-hyperscale-replicas#high-availability-replica>)
/// and says of the same switch at the end of scaling: "open connections to the current database engine will be terminated,
/// and uncommitted transactions will be rolled back."
/// <https://learn.microsoft.com/en-us/azure/azure-sql/database/scale-resources>
/// The other tiers don't need it, because there the writable copy has the same name after a failover.
pub(crate) fn is_only_writer(target: &CollectionTarget, partition: &SourcePartition, writable: Option<bool>) -> bool {
    writable == Some(true) && hyperscale_id(target, partition).is_some()
}

/// Whether the member's name stands for one copy alone. Outside of Hyperscale all copies that are only read have the same
/// name, so without the start of its process nobody knows which one answered.
pub(crate) fn names_one_copy(target: &CollectionTarget, partition: &SourcePartition) -> bool {
    hyperscale_id(target, partition).is_some()
        || database_member(target, partition, DATABASE_COMPUTE) == Some("READ_WRITE")
}

/// Whether the partition is one copy of this very database, on Hyperscale or on another tier.
pub(crate) fn is_database_copy(target: &CollectionTarget, partition: &SourcePartition) -> bool {
    hyperscale_id(target, partition).is_some()
        || matches!(database_member(target, partition, DATABASE_COMPUTE), Some("READ_WRITE" | "READ_ONLY"))
}

fn database_member<'a>(target: &CollectionTarget, partition: &'a SourcePartition, kind: &str) -> Option<&'a str> {
    let database = target.database()?;
    let SourcePartition::InstanceLocal { member: Some(member), .. } = partition else { return None };
    (database.engine == crate::ID
        && member.kind == SharedResourceKind::Node
        && database.incarnation.as_ref() == Some(&member.namespace.id)
        && member.namespace.qualifiers.get("kind").is_some_and(|kind| kind == LOGICAL_DATABASE)
        && member.native.qualifiers.get("kind").is_some_and(|native| native == kind))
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

    #[test]
    fn a_member_needs_a_replica_id_or_a_tier_that_never_has_one() {
        const ID: &str = "91487244-730d-4b83-8e49-d482241c7288";
        for (id, tier, writable, expected) in [
            (Some(ID), Some("Hyperscale"), None, Some((ID, HYPERSCALE_REPLICA))),
            (None, Some("Basic"), Some(true), Some(("READ_WRITE", DATABASE_COMPUTE))),
            (None, Some("Standard"), Some(true), Some(("READ_WRITE", DATABASE_COMPUTE))),
            (None, Some("Premium"), Some(false), Some(("READ_ONLY", DATABASE_COMPUTE))),
            (None, Some("GeneralPurpose"), Some(true), Some(("READ_WRITE", DATABASE_COMPUTE))),
            (None, Some("General Purpose"), Some(true), Some(("READ_WRITE", DATABASE_COMPUTE))),
            (None, Some("BusinessCritical"), Some(false), Some(("READ_ONLY", DATABASE_COMPUTE))),
            (None, Some("Business Critical"), Some(false), Some(("READ_ONLY", DATABASE_COMPUTE))),
            (None, Some("Premium"), None, None),
            (None, Some("Hyperscale"), Some(true), None),
            (None, Some("another tier"), Some(true), None),
            (None, None, Some(true), None),
        ] {
            let found = member(id, tier, writable);
            let found = found.as_ref().map(|member| (member.id.as_str(), member.qualifiers["kind"].as_str()));
            assert_eq!(found, expected, "{id:?} {tier:?} {writable:?}");
        }
    }

    #[test]
    fn a_copy_belongs_to_its_own_database_and_has_a_known_name() {
        use culprit_model::{DatabaseIdentity, SharedResourceIdentity};
        const ID: &str = "91487244-730d-4b83-8e49-d482241c7288";
        let mut database = DatabaseIdentity::server(crate::ID, "app", "fixture.invalid", 1433, None);
        database.incarnation = Some("logical-guid".into());
        let target = CollectionTarget::from(database);
        let copy = |logical: &str, kind: &str, id: &str| SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: crate::ID,
                kind: SharedResourceKind::Node,
                namespace: NativeIdentity::new(logical).qualified("kind", LOGICAL_DATABASE),
                native: NativeIdentity::new(id).qualified("kind", kind),
            }),
            epoch: Some("start".into()),
        };
        for (partition, named, hyperscale) in [
            (copy("logical-guid", DATABASE_COMPUTE, "READ_WRITE"), true, None),
            (copy("logical-guid", DATABASE_COMPUTE, "READ_ONLY"), true, None),
            (copy("logical-guid", HYPERSCALE_REPLICA, ID), true, Some(ID)),
            (copy("logical-guid", DATABASE_COMPUTE, ID), false, None),
            (copy("logical-guid", HYPERSCALE_REPLICA, "READ_WRITE"), false, None),
            (copy("logical-guid", "another kind", ID), false, None),
            (copy("another-guid", DATABASE_COMPUTE, "READ_WRITE"), false, None),
            (SourcePartition::Target, false, None),
        ] {
            assert_eq!(is_database_copy(&target, &partition), named, "{partition:?}");
            assert_eq!(hyperscale_id(&target, &partition), hyperscale, "{partition:?}");
            // Without the start of its process, a copy that is only read outside of Hyperscale could be any of them.
            let shared = partition.member().is_some_and(|member| member.native.id == "READ_ONLY");
            assert_eq!(names_one_copy(&target, &partition), named && !shared, "{partition:?}");
        }
    }
}
