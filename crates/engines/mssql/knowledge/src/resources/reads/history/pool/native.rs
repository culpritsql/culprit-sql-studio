//! Pool-wide views need the real anchor, effective visibility, native startup and a complete pool-local ID roster.
//! https://learn.microsoft.com/azure/azure-sql/database-watcher-data#data-collection-in-elastic-pools
//! These are current read fences; neither an anchor GUID nor a PID becomes a stable compute/pool incarnation.
use super::CurrentContext;
use crate::local_source::process;
use crate::resources::pool::{
    MAX_MSSQL_POOL_MEMBERS, MssqlPoolCurrentAuthority, MssqlPoolNativeAuthority, MssqlPoolNativeLimitation,
    MssqlPoolNativeMember, MssqlPoolNativeScope, MssqlPoolScopeQualification, operational_qualification, partition_of,
};
use crate::row::{invalid_data, text};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::time::canonical_time;
use culprit_model::{NativeIdentity, Result};
use culprit_protocol::{CollectionStop, SourcePartition};

/// [`members`] puts them in order: the server would take query memory for it.
pub const MEMBERS: &str = r#"SELECT /* culprit */ TOP (@P1) g.database_id,g.database_name,g.server_name,
 CONVERT(varchar(36),g.logical_database_guid) AS logical_database_guid,
 CONVERT(varchar(36),g.physical_database_guid) AS physical_database_guid,g.primary_group_id
 FROM sys.dm_user_db_resource_governance g OPTION(MAXDOP 1)"#;

#[derive(Clone, PartialEq, Eq)]
pub struct Context {
    pub current: CurrentContext,
    pub scope: MssqlPoolNativeScope,
    process: Option<process::ProcessEpoch>,
}
impl Context {
    /// When the process started that serves this pool.
    pub fn server_started_at(&self) -> Option<culprit_model::UtcInstant> {
        process::started_at(&self.current.point.observed_at, self.process.as_ref()?.ran_for_ms())
    }
    pub async fn read(reader: &mut impl SqlServerSession) -> Result<Self> {
        let current = CurrentContext::read_native(reader).await?;
        Self::with_current(reader, current).await
    }
    async fn with_current(reader: &mut impl SqlServerSession, current: CurrentContext) -> Result<Self> {
        let limitation = match operational_qualification(&current.point) {
            MssqlPoolScopeQualification::Qualified => None,
            MssqlPoolScopeQualification::UnqualifiedTier => Some(MssqlPoolNativeLimitation::UnqualifiedTier),
            MssqlPoolScopeQualification::VisibilityUnavailable => {
                Some(MssqlPoolNativeLimitation::VisibilityUnavailable)
            }
        };
        if let Some(reason) = limitation {
            return Ok(Self { current, scope: MssqlPoolNativeScope::Unavailable { reason }, process: None });
        }
        current.check_transport(reader)?;
        let observation = process::read_azure(reader).await?;
        current.check_transport(reader)?;
        let process = observation.epoch;
        if current.point.native_tier.as_deref() == Some("Hyperscale") && observation.replica_id.is_none() {
            return Ok(Self {
                current,
                scope: MssqlPoolNativeScope::Unavailable {
                    reason: MssqlPoolNativeLimitation::ComputeMemberUnavailable,
                },
                process,
            });
        }
        let Some(epoch) = process.as_ref() else {
            return Ok(Self {
                current,
                scope: MssqlPoolNativeScope::Unavailable { reason: MssqlPoolNativeLimitation::ProcessEpochUnavailable },
                process: None,
            });
        };
        let rows = reader
            .query(
                MEMBERS,
                vec![SqlParameter::Integer((MAX_MSSQL_POOL_MEMBERS + 1) as i64)],
                MAX_MSSQL_POOL_MEMBERS + 1,
            )
            .await
            .map_err(ReadError::into_error)?;
        current.check_transport(reader)?;
        let mut scope = if rows.len() > MAX_MSSQL_POOL_MEMBERS {
            MssqlPoolNativeScope::Unavailable { reason: MssqlPoolNativeLimitation::MemberRosterLimit }
        } else if rows.is_empty() {
            MssqlPoolNativeScope::Unavailable { reason: MssqlPoolNativeLimitation::MemberRosterUnavailable }
        } else {
            MssqlPoolNativeScope::Observed {
                process_epoch: epoch.key()?,
                anchor_replica_id: observation.replica_id,
                members: members(&rows)?,
            }
        };
        if !scope.is_valid_for(&current.point) {
            return Err(CollectionStop::SourceChanged.error());
        }
        if let Err(error) = scope.key() {
            if CollectionStop::from_error(&error) != CollectionStop::ByteLimit {
                return Err(error);
            }
            scope = MssqlPoolNativeScope::Unavailable { reason: MssqlPoolNativeLimitation::MemberRosterLimit };
        }
        Ok(Self { current, scope, process })
    }
    pub async fn recheck(&self, reader: &mut impl SqlServerSession) -> Result<Self> {
        let current = self.current.recheck(reader).await?;
        Self::with_current(reader, current).await
    }
    pub fn partition(&self) -> SourcePartition {
        partition_of(&self.current.point.pool, self.scope.start())
    }
    pub fn confirms(&self, after: &Self, last_at: &str) -> bool {
        self.current.confirms(&after.current, last_at) && self.scope == after.scope && self.process == after.process
    }
    pub fn authority(&self, after: &Self) -> Result<MssqlPoolCurrentAuthority> {
        if !self.confirms(after, &self.current.point.observed_at) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let authority = MssqlPoolCurrentAuthority {
            before: self.current.point.clone(),
            after: after.current.point.clone(),
            native: Some(Box::new(MssqlPoolNativeAuthority { before: self.scope.clone(), after: after.scope.key()? })),
            process: None,
        };
        if !authority.is_valid() {
            return Err(invalid_data());
        }
        Ok(authority)
    }
    pub fn accepts_profile(&self, row: &crate::row::NativeRow) -> Result<bool> {
        let MssqlPoolNativeScope::Observed { anchor_replica_id, .. } = &self.scope else {
            return Ok(false);
        };
        Ok(crate::row::integer(row, "engine_edition")? == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE
            && crate::row::optional_text(row, "database_edition")? == self.current.point.native_tier
            && crate::replica::id(row, "replica_id")? == *anchor_replica_id
            && crate::row::database_writable(row)? == Some(self.current.point.database_writable))
    }
    pub fn accepts_counter_point(&self, row: &crate::row::NativeRow) -> Result<bool> {
        let matches = match &self.process {
            Some(process) => process.matches_counter_point(row)?,
            None => false,
        };
        Ok(matches
            && self.accepts_profile(row)?
            && crate::row::integer(row, "edition")? == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE
            && canonical_time(&crate::row::text(row, "observed_at")?)?
                == canonical_time(&crate::row::text(row, "counter_observed_at")?)?)
    }
}
/// In one order, because two readings of the same members have to be equal.
fn members(rows: &[crate::row::NativeRow]) -> Result<Vec<MssqlPoolNativeMember>> {
    let mut members = rows.iter().map(member).collect::<Result<Vec<_>>>()?;
    members.sort_by_key(|member| member.database_id);
    Ok(members)
}
fn member(row: &crate::row::NativeRow) -> Result<MssqlPoolNativeMember> {
    Ok(MssqlPoolNativeMember {
        database_id: crate::row::code::<u32>(row, "database_id")?,
        database_name: text(row, "database_name")?,
        identity: NativeIdentity::new(text(row, "server_name")?)
            .qualified("logical_database_guid", text(row, "logical_database_guid")?)
            .qualified("physical_database_guid", text(row, "physical_database_guid")?),
        workload_group_id: crate::row::code::<u32>(row, "primary_group_id")?,
    })
}

#[cfg(test)]
mod tests {
    use super::super::fixture::{current_member, members as only_member, process_start};
    use super::*;
    use crate::row::{NativeRow, Val, replace};
    use crate::session::scripted::FakeRead;

    /// Another server of the pool counts for itself. Its numbers would look like a jump of the first one's.
    #[tokio::test]
    async fn two_readings_are_of_one_pool_only_on_one_connection_with_the_same_members_and_in_this_order() {
        let answered = async |at: &str, connection: u64, members: Vec<NativeRow>| {
            let rows = [vec![current_member(at)], vec![process_start(true)], members];
            let mut reader = FakeRead::new(rows.map(Ok).into()).with_generation(connection);
            Context::read(&mut reader).await.unwrap()
        };
        let (at, later) = ("2020-01-01T06:00:00Z", "2020-01-01T06:00:05Z");
        let before = answered(at, 1, only_member()).await;
        assert!(matches!(before.scope, MssqlPoolNativeScope::Observed { .. }));
        assert!(before.confirms(&answered(later, 1, only_member()).await, at));
        assert!(!before.confirms(&answered(later, 2, only_member()).await, at), "another server can have answered");
        assert!(!before.confirms(&before, later), "a reading from before the last one");
        let moved = vec![replace(&only_member()[0], &[("primary_group_id", Val::Int(4))])];
        assert!(!before.confirms(&answered(later, 1, moved).await, at), "its database moved to other resources");
    }

    #[test]
    fn the_same_members_are_equal_in_whatever_order_the_server_sends_them() {
        let row = |id: i64| {
            NativeRow::of(&[
                ("database_id", Val::Int(id)),
                ("database_name", Val::Text(format!("database {id}"))),
                ("server_name", Val::Text("server".into())),
                ("logical_database_guid", Val::Text(format!("logical {id}"))),
                ("physical_database_guid", Val::Text(format!("physical {id}"))),
                ("primary_group_id", Val::Int(100 + id)),
            ])
        };
        let first = members(&[row(7), row(5), row(12)]).unwrap();
        assert_eq!(first.iter().map(|member| member.database_id).collect::<Vec<_>>(), [5, 7, 12]);
        assert_eq!(first, members(&[row(12), row(7), row(5)]).unwrap());
        assert!(!MEMBERS.contains("ORDER BY"), "to sort, the server takes query memory for each reading");
        let unnamed = replace(&row(5), &[("database_name", Val::Null)]);
        assert!(members(&[row(7), unnamed]).is_err(), "a member that can't be read is never left out");
    }
}
