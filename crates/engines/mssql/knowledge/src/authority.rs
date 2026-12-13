use culprit_model::{Digest, NativeIdentity, ObservationBounds, Result, SharedResourceKind, UtcInstant};
use culprit_mssql_portable::ID;
use culprit_protocol::{CollectionStop, NativeReadContext, SourcePartition};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU32;
use ts_rs::TS;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct SqlServerVersion {
    pub edition: NonZeroU32,
    pub major: NonZeroU32,
}

/// The host obtains both operands independently from its qualified native database probe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = ID)]
pub struct LocalDatabaseAuthority {
    pub identity: NativeIdentity,
    /// Canonical source epoch computed by the host from the original native identity.
    pub recovery_epoch: Digest,
}

impl LocalDatabaseAuthority {
    pub fn from_identity(identity: &NativeIdentity) -> Result<Self> {
        Ok(Self { recovery_epoch: Digest::parse(&identity.key()?)?, identity: identity.clone() })
    }

    pub fn database_id(&self) -> Option<u32> {
        self.identity.id.parse().ok().filter(|id: &u32| native_id(*id) && id.to_string() == self.identity.id)
    }

    pub fn matches(&self, context: &NativeReadContext) -> bool {
        context.target.database().is_some_and(|db| db.engine == ID)
            && context.has_qualified_local_owner()
            && matches!(&context.partition, SourcePartition::InstanceLocal { member: Some(member), epoch: Some(epoch) }
                if member.kind == SharedResourceKind::Instance && epoch == self.recovery_epoch.as_str())
            && self.database_id().is_some()
            && self.identity.is_valid()
            && self.qualifier("kind") == Some("sql-server-local-database-recovery-epoch")
            && self.qualifier("database_created_without_offset").is_some_and(native_clock)
            && ["database_file_guid", "database_guid", "recovery_fork_guid"]
                .iter()
                .all(|key| self.qualifier(key).is_some_and(native_guid))
            && self.qualifier("instance_epoch").is_some()
    }

    pub(crate) fn qualifier(&self, key: &str) -> Option<&str> {
        self.identity.qualifiers.get(key).map(String::as_str)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = ID)]
pub struct AzureDatabaseAuthority {
    pub logical_guid: String,
    pub physical_guid: String,
}

impl AzureDatabaseAuthority {
    pub fn matches(&self, context: &NativeReadContext) -> bool {
        context.is_valid()
            && context.partition == SourcePartition::Target
            && native_guid(&self.logical_guid)
            && native_guid(&self.physical_guid)
            && context.target.database().is_some_and(|db| {
                db.engine == ID && db.incarnation.as_ref().is_some_and(|id| id.eq_ignore_ascii_case(&self.logical_guid))
            })
    }
}

pub(crate) fn native_id(id: u32) -> bool {
    (1..=i32::MAX as u32).contains(&id)
}

pub(crate) fn native_guid(value: &str) -> bool {
    guid_shape(value) && value.bytes().any(|byte| !matches!(byte, b'-' | b'0'))
}

pub(crate) fn guid_shape(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) { byte == b'-' } else { byte.is_ascii_hexdigit() }
        })
}

/// A native SQL datetime with no offset. Appending Z here checks calendar syntax only.
pub(crate) fn native_clock(value: &str) -> bool {
    native_datetime(value, "1753", 7)
}

pub(crate) fn native_datetime(value: &str, minimum_year: &str, fractional_digits: usize) -> bool {
    let fraction = value.as_bytes().get(19..).unwrap_or_default();
    (19..=19 + 1 + fractional_digits).contains(&value.len())
        && value.get(..4).is_some_and(|year| year >= minimum_year)
        && value.as_bytes().get(10) == Some(&b'T')
        // SQL Server's local datetime types represent seconds 00 through 59.
        && matches!(value.as_bytes().get(17), Some(b'0'..=b'5'))
        && (fraction.is_empty()
            || matches!(fraction, [b'.', digits @ ..] if !digits.is_empty() && digits.iter().all(u8::is_ascii_digit)))
        && UtcInstant::parse(&format!("{value}Z")).is_ok()
}

pub(crate) fn ordered(start: &UtcInstant, end: &UtcInstant) -> bool {
    ObservationBounds::new(start.as_str(), end.as_str()).is_some()
}

pub(crate) fn within(point: &UtcInstant, start: &UtcInstant, end: &UtcInstant) -> bool {
    ObservationBounds::new(start.as_str(), end.as_str()).is_some_and(|bounds| bounds.contains(point.as_str()))
}

pub(crate) fn changed<T>() -> Result<T> {
    Err(CollectionStop::SourceChanged.error())
}

pub(crate) fn invalid<T>() -> Result<T> {
    Err(CollectionStop::InvalidPage.error())
}

#[cfg(test)]
pub(crate) mod fixture {
    use super::*;
    use culprit_model::{DatabaseIdentity, SharedResourceIdentity};
    use culprit_protocol::CollectionTarget;

    pub(crate) const BOXED_2022: SqlServerVersion = SqlServerVersion {
        edition: NonZeroU32::new(crate::platform::ENGINE_EDITION_ENTERPRISE as u32).unwrap(),
        major: NonZeroU32::new(16).unwrap(),
    };

    pub(crate) const GUID: &str = "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb";
    pub(crate) const FORK: &str = "cccccccc-1111-2222-3333-dddddddddddd";
    pub(crate) const LOCAL: &str = "2026-10-01T12:00:00.001";

    pub(crate) fn point(second: u8) -> UtcInstant {
        UtcInstant::parse(&format!("2026-10-01T12:00:{second:02}Z")).unwrap()
    }

    pub(crate) fn local() -> (NativeReadContext, LocalDatabaseAuthority) {
        let recovery_epoch = Digest::parse(&"a".repeat(64)).unwrap();
        let authority = LocalDatabaseAuthority {
            identity: NativeIdentity::new("7")
                .qualified("kind", "sql-server-local-database-recovery-epoch")
                .qualified("database_created_without_offset", LOCAL)
                .qualified("database_file_guid", GUID)
                .qualified("database_guid", GUID)
                .qualified("recovery_fork_guid", FORK)
                .qualified("instance_epoch", "instance-start"),
            recovery_epoch,
        };
        let member = SharedResourceIdentity {
            engine: ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("namespace"),
            native: NativeIdentity::new("instance"),
        };
        let context = NativeReadContext {
            target: CollectionTarget::Database(DatabaseIdentity::server(ID, "shop", "example.invalid", 1433, None)),
            partition: SourcePartition::InstanceLocal {
                member: Some(member),
                epoch: Some(authority.recovery_epoch.as_str().into()),
            },
            observed_from: point(0).to_string(),
            observed_until: point(5).to_string(),
            database_writable: Some(true),
        };
        (context, authority)
    }
}
