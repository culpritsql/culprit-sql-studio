use super::*;
use crate::connect::{Connector, Flavor};
use culprit_core::{DatabaseIdentity, telemetry::SharedResourceIdentity};
use mysql_async::Value;

#[derive(Clone, Debug)]
pub(crate) struct ConnectionContext {
    pub database: DatabaseIdentity,
    pub database_name: String,
    pub server_id: u64,
    pub server_name: String,
    pub connection_id: u64,
    pub version: String,
    pub flavor: Flavor,
    pub login: String,
    pub at: String,
    pub performance_schema: bool,
    pub read_only: bool,
}
impl ConnectionContext {
    pub(crate) fn same_source(&self, other: &Self) -> bool {
        self.database == other.database
            && self.database_name == other.database_name
            && self.server_id == other.server_id
            && self.server_name == other.server_name
            && self.connection_id == other.connection_id
            && self.version == other.version
            && self.flavor == other.flavor
            && self.login == other.login
            && self.performance_schema == other.performance_schema
            && self.read_only == other.read_only
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Metadata {
    pub connection: ConnectionContext,
    pub database_wide: bool,
    pub process_wide: bool,
    /// Server process lifetime only. Never a reset marker for independently reset digest/table/status counters.
    pub started_second: Option<u64>,
    pub member: Option<SharedResourceIdentity>,
}
impl Metadata {
    pub(crate) fn same_activity_source(&self, other: &Self) -> bool {
        self.connection.same_source(&other.connection)
            && self.started_second == other.started_second
            && self.member == other.member
    }
    pub(crate) fn activity_context(&self, after: &Self) -> Result<culprit_core::telemetry::NativeReadContext> {
        use culprit_core::telemetry::{CollectionStop, NativeReadContext, SourcePartition, canonical_time};
        if !self.same_activity_source(after) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let epoch = super::local_context::process_epoch(self.started_second.ok_or_else(invalid)?);
        let context = NativeReadContext {
            target: self.connection.database.clone().into(),
            partition: SourcePartition::InstanceLocal { member: self.member.clone(), epoch: Some(epoch) },
            database_writable: Some(!self.connection.read_only),
            observed_from: canonical_time(&self.connection.at)?,
            observed_until: canonical_time(&after.connection.at)?,
        };
        if !context.is_valid() {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(context)
    }
    pub(crate) fn same_source(&self, other: &Self) -> bool {
        self.connection.same_source(&other.connection)
            && self.database_wide == other.database_wide
            && self.process_wide == other.process_wide
            && self.started_second == other.started_second
            && self.member == other.member
    }
}
pub(crate) async fn read<R: QueryRead>(reader: &mut R, connector: &Connector) -> Result<Metadata> {
    read_identity(reader, connector, IdentityPurpose::Snapshot).await
}
/// Operational status needs a stable member on both sides of the read. The status query supplies its own reset age.
pub(crate) async fn operational<R: QueryRead>(reader: &mut R, connector: &Connector) -> Result<Metadata> {
    read_identity(reader, connector, IdentityPurpose::Operational).await
}
pub(crate) async fn activity<R: QueryRead>(reader: &mut R, connector: &Connector) -> Result<Metadata> {
    read_identity(reader, connector, IdentityPurpose::Activity).await
}
pub(crate) async fn settings<R: QueryRead>(reader: &mut R, connector: &Connector) -> Result<Metadata> {
    read_identity(reader, connector, IdentityPurpose::Settings).await
}
pub(crate) async fn instance_snapshot<R: QueryRead>(
    reader: &mut R,
    connector: &Connector,
    held_start: Option<u64>,
) -> Result<Metadata> {
    read_identity(reader, connector, IdentityPurpose::InstanceSnapshot { held_start }).await
}
#[derive(Clone, Copy)]
enum IdentityPurpose {
    Snapshot,
    Operational,
    InstanceSnapshot { held_start: Option<u64> },
    Activity,
    Settings,
}
impl IdentityPurpose {
    fn needs_process_epoch(self, connection: &ConnectionContext) -> bool {
        match self {
            Self::Snapshot | Self::Operational => false,
            Self::InstanceSnapshot { .. } => match connection.flavor {
                Flavor::Mysql => true,
                Flavor::Mariadb => super::local_context::has_mariadb_uid(&connection.version),
            },
            Self::Activity => connection.performance_schema,
            // Both products retain the existing global-status clock while instrumentation is disabled.
            // No statement consumer, instrumentation or workload source is enabled by this read.
            Self::Settings => true,
        }
    }
}
async fn read_identity<R: QueryRead>(
    reader: &mut R,
    connector: &Connector,
    purpose: IdentityPurpose,
) -> Result<Metadata> {
    let connection = connection_context(reader, connector).await?;
    // SHOW GLOBAL STATUS is available to a monitoring account without a Performance Schema table grant.
    // Read uptime once on the held transport. Its UTC bounds must give a single possible start second.
    let startup = match purpose {
        _ if !purpose.needs_process_epoch(&connection) => StartupClock::Unavailable,
        IdentityPurpose::InstanceSnapshot { held_start: Some(start) } => StartupClock::Known(start),
        IdentityPurpose::InstanceSnapshot { held_start: None } => StartupClock::observe_uptime(reader).await?,
        _ => StartupClock::Known(process_started_second(reader, connection.flavor).await?),
    };
    let grantee = grantee(&connection.login)?;
    // Direct global/schema privileges are sufficient proof. Role-only grants remain unverified rather than
    // interpreting server-specific role expansion or silently claiming an inventory is database-wide.
    let member = member_projection(&connection, purpose);
    let clock_projection = if matches!(startup, StartupClock::BetweenBounds { .. }) {
        ", UNIX_TIMESTAMP() AS observed_second"
    } else {
        ""
    };
    let visibility = one(reader, &format!("SELECT
        (EXISTS(SELECT 1 FROM information_schema.USER_PRIVILEGES WHERE GRANTEE=? AND PRIVILEGE_TYPE='SELECT')
          OR EXISTS(SELECT 1 FROM information_schema.SCHEMA_PRIVILEGES WHERE GRANTEE=? AND TABLE_SCHEMA=? AND PRIVILEGE_TYPE='SELECT')) AS database_wide,
        EXISTS(SELECT 1 FROM information_schema.USER_PRIVILEGES WHERE GRANTEE=? AND PRIVILEGE_TYPE='PROCESS') AS process_wide,
        {member} AS native_member{clock_projection}"),
        vec![Value::from(grantee.clone()),Value::from(grantee.clone()),Value::from(connection.database_name.clone()),Value::from(grantee)]).await?;
    let started_second = startup.resolve(&connection, &visibility)?;
    let member = if started_second.is_some() || matches!(purpose, IdentityPurpose::Operational) {
        visibility
            .native_text("native_member")?
            .map(|value| super::instance::resource(connection.flavor, &value))
            .transpose()?
    } else {
        None
    };
    Ok(Metadata {
        connection,
        database_wide: flag(&visibility, "database_wide")?,
        process_wide: flag(&visibility, "process_wide")?,
        started_second: if matches!(purpose, IdentityPurpose::InstanceSnapshot { .. }) && member.is_none() {
            None
        } else {
            started_second
        },
        member,
    })
}

enum StartupClock {
    Unavailable,
    Known(u64),
    BetweenBounds { uptime: u64 },
}
impl StartupClock {
    async fn observe_uptime<R: QueryRead>(reader: &mut R) -> Result<Self> {
        let row = match one(reader, "SHOW GLOBAL STATUS LIKE 'Uptime'", vec![]).await {
            Ok(row) => row,
            Err(error) if error.code == culprit_core::ErrorCode::PermissionDenied && error.detail.is_none() => {
                return Ok(Self::Unavailable);
            }
            Err(error) => return Err(error),
        };
        if text(&row, "variable_name")? != "Uptime" {
            return Err(invalid());
        }
        Ok(Self::BetweenBounds { uptime: integer(&row, "value")? })
    }
    fn resolve(self, connection: &ConnectionContext, visibility: &Rec) -> Result<Option<u64>> {
        match self {
            Self::Unavailable => Ok(None),
            Self::Known(start) => Ok(Some(start)),
            Self::BetweenBounds { uptime } => {
                let before = culprit_core::format::epoch_seconds(&connection.at)
                    .filter(|at| *at >= 0.0)
                    .ok_or_else(invalid)?
                    .floor() as u64;
                let after = integer(visibility, "observed_second")?;
                Ok((before == after).then(|| before.checked_sub(uptime)).flatten())
            }
        }
    }
}

pub(crate) fn grantee(login: &str) -> Result<String> {
    let (user, host) = login.rsplit_once('@').ok_or_else(invalid)?;
    Ok(format!("'{}'@'{}'", user.replace('\'', "''"), host.replace('\'', "''")))
}

fn member_projection(connection: &ConnectionContext, purpose: IdentityPurpose) -> &'static str {
    if !matches!(purpose, IdentityPurpose::Operational) && !purpose.needs_process_epoch(connection) {
        return "NULL";
    }
    super::instance::member_expression(connection.flavor, &connection.version)
}

/// Native connection/database identity and its own UTC clock, without inventing unqueried visibility facts.
pub(crate) async fn connection_context<R: QueryRead>(
    reader: &mut R,
    connector: &Connector,
) -> Result<ConnectionContext> {
    let database = crate::probe::database_of(connector)?;
    let row = one(
        reader,
        "SELECT (SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME=?) AS database_name,
          @@GLOBAL.server_id AS server_id, @@hostname AS server_name, CONNECTION_ID() AS connection_id,
          VERSION() AS version, CURRENT_USER() AS login, @@performance_schema AS performance_schema,
          @@GLOBAL.read_only AS read_only,
          DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at",
        vec![Value::from(database.clone())],
    )
    .await?;
    let database_name = row.native_text("database_name")?.ok_or_else(|| {
        culprit_core::Error::not_found(culprit_core::t!("provider.mysql.probe.no_such_database", database = &database))
    })?;
    let version = text(&row, "version")?;
    let flavor = Flavor::of_version(&version);
    Ok(ConnectionContext {
        database: DatabaseIdentity::server(
            culprit_core::engine_ids::MYSQL,
            &database_name,
            &connector.host,
            connector.port,
            None,
        ),
        database_name,
        server_id: integer(&row, "server_id")?,
        server_name: text(&row, "server_name")?,
        connection_id: integer(&row, "connection_id")?,
        flavor,
        version,
        login: text(&row, "login")?,
        at: text(&row, "observed_at")?,
        performance_schema: flag(&row, "performance_schema")?,
        read_only: flag(&row, "read_only")?,
    })
}

/// The fixed native server startup time in whole Unix seconds, recovered within one statement: both Uptime
/// and UNIX_TIMESTAMP() use the same query-start second. This timestamp generation retains one-second
/// resolution, including when hashed; it is neither a globally unique boot nonce nor proof of an independent
/// digest/table/status counter reset.
/// https://github.com/mysql/mysql-server/blob/8.4/sql/mysqld.cc (show_starttime)
/// https://github.com/MariaDB/server/blob/11.8/sql/mysqld.cc (show_starttime)
pub(crate) async fn process_started_second<R: QueryRead>(reader: &mut R, flavor: Flavor) -> Result<u64> {
    let status = match flavor {
        Flavor::Mysql => "performance_schema.global_status",
        Flavor::Mariadb => "information_schema.GLOBAL_STATUS",
    };
    let clock = one(
        reader,
        &format!(
            "SELECT UNIX_TIMESTAMP() AS observed_second,
            CAST(VARIABLE_VALUE AS UNSIGNED) AS uptime FROM {status} WHERE VARIABLE_NAME='Uptime'"
        ),
        vec![],
    )
    .await?;
    integer(&clock, "observed_second")?.checked_sub(integer(&clock, "uptime")?).ok_or_else(invalid)
}

#[cfg(test)]
mod replication_clock_tests {
    use super::*;
    use crate::read::test_support::Read;
    use culprit_core::{Error, ErrorCode};
    #[tokio::test]
    async fn denied_uptime_leaves_the_raw_channel_read_available_while_budget_stops_propagate() {
        let mut denied = Read::with(vec![Err(Error::new(ErrorCode::PermissionDenied, "denied"))]);
        assert!(matches!(StartupClock::observe_uptime(&mut denied).await, Ok(StartupClock::Unavailable)));
        let exhausted = CollectionStop::QueryLimit.error();
        let mut limited = Read::with(vec![Err(exhausted.clone())]);
        assert_eq!(StartupClock::observe_uptime(&mut limited).await.err().unwrap().detail, exhausted.detail);
    }
}
