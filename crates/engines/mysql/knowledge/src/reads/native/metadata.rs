use super::*;
use crate::reads::session::Value;
use crate::reads::{Flavor, session::Target};
use culprit_model::{
    DatabaseIdentity, SharedResourceIdentity, catalog_key,
    error::{SourceRefusal, SwitchOn},
};

/// MariaDB starts without it, and only a start can switch it on. The current statements and the list of table locks stay
/// off there even then, so all three are named: one restart has to be enough.
pub fn no_performance_schema() -> SourceRefusal {
    SourceRefusal::switched_off_until(
        "performance_schema",
        SwitchOn::new(
            catalog_key!("provider.mysql.switched_off.performance_schema"),
            None,
            "performance_schema=ON, performance_schema_consumer_events_statements_current=ON, \
             performance_schema_instrument='wait/lock/metadata/sql/mdl=ON'",
        ),
    )
}

#[derive(Clone, Debug)]
pub struct ConnectionContext {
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
    pub fn same_source(&self, other: &Self) -> bool {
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

    /// Whether the statement counters of two reads are of the same database on the same server. Each read has a connection
    /// of its own, and a server that becomes a replica counts on.
    fn same_counters(&self, other: &Self) -> bool {
        let Self {
            database,
            database_name,
            server_id,
            server_name,
            connection_id: _,
            version,
            flavor,
            login: _,
            at: _,
            performance_schema,
            read_only: _,
        } = self;
        *database == other.database
            && *database_name == other.database_name
            && *server_id == other.server_id
            && *server_name == other.server_name
            && *version == other.version
            && *flavor == other.flavor
            && *performance_schema == other.performance_schema
    }

    /// Without it the server keeps nothing about its sessions. MariaDB ships with it switched off.
    pub fn require_performance_schema(&self) -> Result<()> {
        if self.performance_schema {
            return Ok(());
        }
        Err(no_performance_schema().into_error())
    }
}

#[derive(Clone, Debug)]
pub struct Metadata {
    pub connection: ConnectionContext,
    pub database_wide: bool,
    pub process_wide: bool,
    /// Server process lifetime only. Never a reset marker for independently reset digest/table/status counters.
    pub started_second: Option<u64>,
    pub member: Option<SharedResourceIdentity>,
}
impl Metadata {
    /// Without this right the server refuses the list of InnoDB's transactions, and with it who holds a lock.
    pub fn require_every_session(&self) -> Result<()> {
        if self.process_wide {
            return Ok(());
        }
        Err(SourceRefusal::missing_right(crate::reads::capture::recipes::rights::PROCESS).into_error())
    }
    pub(crate) fn same_counters(&self, other: &Self) -> bool {
        // A read that falls on the turn of a second doesn't know when the server started.
        fn same<T: PartialEq>(one: &Option<T>, other: &Option<T>) -> bool {
            one.as_ref().zip(other.as_ref()).is_none_or(|(one, other)| one == other)
        }
        self.connection.same_counters(&other.connection)
            && same(&self.started_second, &other.started_second)
            && same(&self.member, &other.member)
    }
    pub fn same_activity_source(&self, other: &Self) -> bool {
        self.connection.same_source(&other.connection)
            && self.started_second == other.started_second
            && self.member == other.member
    }
    pub fn activity_context(&self, after: &Self) -> Result<culprit_protocol::NativeReadContext> {
        use culprit_model::time::canonical_time;
        use culprit_protocol::{CollectionStop, NativeReadContext, SourcePartition};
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
    pub fn same_source(&self, other: &Self) -> bool {
        self.connection.same_source(&other.connection)
            && self.database_wide == other.database_wide
            && self.process_wide == other.process_wide
            && self.started_second == other.started_second
            && self.member == other.member
    }
}
pub async fn read<R: QueryRead>(reader: &mut R, target: Target<'_>) -> Result<Metadata> {
    read_identity(reader, target, IdentityPurpose::Snapshot).await
}
/// Operational status needs a stable member on both sides of the read. The status query supplies its own reset age.
pub async fn operational<R: QueryRead>(reader: &mut R, target: Target<'_>) -> Result<Metadata> {
    read_identity(reader, target, IdentityPurpose::Operational).await
}
/// The most that one of these reads sends: three statements, and two of them have bound values.
pub const IDENTITY_QUERIES: u32 = 5;
pub async fn activity<R: QueryRead>(reader: &mut R, target: Target<'_>) -> Result<Metadata> {
    read_identity(reader, target, IdentityPurpose::Activity).await
}
pub async fn settings<R: QueryRead>(reader: &mut R, target: Target<'_>) -> Result<Metadata> {
    read_identity(reader, target, IdentityPurpose::Settings).await
}
pub async fn instance_snapshot<R: QueryRead>(
    reader: &mut R,
    target: Target<'_>,
    held_start: Option<u64>,
) -> Result<Metadata> {
    read_identity(reader, target, IdentityPurpose::InstanceSnapshot { held_start }).await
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
async fn read_identity<R: QueryRead>(reader: &mut R, target: Target<'_>, purpose: IdentityPurpose) -> Result<Metadata> {
    let connection = connection_context(reader, target).await?;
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
    let visibility_query =
        crate::instance::visibility_sql(member, matches!(startup, StartupClock::BetweenBounds { .. }));
    let visibility = one(
        reader,
        &visibility_query,
        vec![
            Value::from(grantee.clone()),
            Value::from(grantee.clone()),
            Value::from(connection.database_name.clone()),
            Value::from(grantee),
        ],
    )
    .await?;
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
        let row = match one(reader, crate::instance::UPTIME_SHOW_SQL, vec![]).await {
            Ok(row) => row,
            Err(error) if error.code == culprit_model::ErrorCode::PermissionDenied && error.detail.is_none() => {
                return Ok(Self::Unavailable);
            }
            Err(error) => return Err(error),
        };
        Ok(Self::BetweenBounds { uptime: crate::instance::decode_uptime_show(&row)? })
    }
    fn resolve(self, connection: &ConnectionContext, visibility: &Rec) -> Result<Option<u64>> {
        match self {
            Self::Unavailable => Ok(None),
            Self::Known(start) => Ok(Some(start)),
            Self::BetweenBounds { uptime } => {
                let before = culprit_model::format::epoch_seconds(&connection.at)
                    .filter(|at| *at >= 0.0)
                    .ok_or_else(invalid)?
                    .floor() as u64;
                let after = integer(visibility, "observed_second")?;
                Ok((before == after).then(|| before.checked_sub(uptime)).flatten())
            }
        }
    }
}

pub use crate::instance::grantee;

fn member_projection(connection: &ConnectionContext, purpose: IdentityPurpose) -> &'static str {
    if !matches!(purpose, IdentityPurpose::Operational) && !purpose.needs_process_epoch(connection) {
        return "NULL";
    }
    super::instance::member_expression(connection.flavor, &connection.version)
}

/// Native connection/database identity and its own UTC clock, without inventing unqueried visibility facts.
pub async fn connection_context<R: QueryRead>(reader: &mut R, target: Target<'_>) -> Result<ConnectionContext> {
    let database = target.requested_database()?;
    let row = one(reader, &crate::instance::connection_context_sql(), vec![Value::from(database)]).await?;
    let database_name = crate::probe::resolved_database(&row, database)?;
    let version = text(&row, "version")?;
    let flavor = Flavor::of_version(&version);
    Ok(ConnectionContext {
        database: DatabaseIdentity::server(crate::ID, &database_name, target.host, target.port, None),
        database_name,
        server_id: integer(&row, "server_id")?,
        server_name: text(&row, "server_name")?,
        connection_id: integer(&row, "connection_id")?,
        flavor,
        version,
        login: text(&row, "login")?,
        at: text(&row, "observed_at")?,
        performance_schema: flag(&row, "performance_schema")?,
        read_only: crate::instance::reads_only(&row, "read_only", "innodb_read_only")?,
    })
}

/// The fixed native server startup time in whole Unix seconds, recovered within one statement: both Uptime
/// and UNIX_TIMESTAMP() use the same query-start second. This timestamp generation retains one-second
/// resolution, including when hashed; it is neither a globally unique boot nonce nor proof of an independent
/// digest/table/status counter reset.
/// https://github.com/mysql/mysql-server/blob/8.4/sql/mysqld.cc (show_starttime)
/// https://github.com/MariaDB/server/blob/11.8/sql/mysqld.cc (show_starttime)
pub async fn process_started_second<R: QueryRead>(reader: &mut R, flavor: Flavor) -> Result<u64> {
    let clock = one(reader, crate::instance::process_started_sql(flavor), vec![]).await?;
    crate::instance::decode_process_started(&clock)
}

#[cfg(test)]
mod role_tests {
    use super::*;
    use crate::reads::{capture::progress::test_support as server, testing::Read};

    fn answer(settings: &[(&str, Value)]) -> Rec {
        let mut context = server::bound(server::BEFORE, "8.4.6", Some(server::UUID), false, 100, true);
        context.remove(0).unwrap()[0].with_fields(settings)
    }

    /// An Aurora reader leaves `read_only` off.
    #[test]
    fn a_server_that_is_read_only_in_one_of_two_ways_isnt_writable() {
        let on = |setting| (setting, Value::UInt(1));
        for (settings, writable) in [
            (vec![], true),
            (vec![on("read_only")], false),
            (vec![on("innodb_read_only")], false),
            (vec![on("read_only"), on("innodb_read_only")], false),
            // MariaDB without InnoDB.
            (vec![("innodb_read_only", Value::Null)], true),
            (vec![on("read_only"), ("innodb_read_only", Value::Null)], false),
        ] {
            let target = Target { host: "db.example", port: 3306, database: Some("shop") };
            let mut reader = Read::with(vec![Ok(vec![answer(&settings)])]);
            let read = Metadata {
                connection: crate::reads::testing::complete(connection_context(&mut reader, target)).unwrap(),
                database_wide: true,
                process_wide: true,
                started_second: Some(server::STARTED_SECOND),
                member: None,
            };
            assert_eq!(read.activity_context(&read).unwrap().database_writable, Some(writable), "{settings:?}");
        }
        for (unread, value) in [("read_only", Value::Null), ("innodb_read_only", Value::UInt(2))] {
            let row = answer(&[(unread, value)]);
            assert!(crate::instance::reads_only(&row, "read_only", "innodb_read_only").is_err(), "{unread}");
        }
        let without = Rec::from_values(vec![("read_only", Value::UInt(0))]);
        assert!(crate::instance::reads_only(&without, "read_only", "innodb_read_only").is_err(), "nobody asked for it");
    }

    /// A server that doesn't have the setting refuses every statement that names it directly.
    #[test]
    fn mariadb_without_innodb_can_run_every_statement_that_asks_whether_the_server_is_read_only() {
        use crate::jobs::events_query;
        for (sql, name) in [
            (crate::instance::connection_context_sql(), "innodb_read_only"),
            (events_query(Flavor::Mysql), "source_innodb_read_only"),
            (events_query(Flavor::Mariadb), "source_innodb_read_only"),
        ] {
            assert!(sql.contains("@@GLOBAL.read_only AS "), "{sql}");
            assert!(sql.contains(&format!("{} AS {name}", crate::instance::INNODB_READ_ONLY)), "{sql}");
            // What MariaDB runs: it skips the comment for MySQL and opens its own.
            let mariadb =
                sql.replace("/*!50700 ,@@GLOBAL.innodb_read_only */", "").replace("/*M! ", "").replace(" */)", ")");
            assert!(
                !mariadb.contains("@@GLOBAL.innodb_read_only") && mariadb.contains("VARIABLE_NAME='INNODB_READ_ONLY'")
            );
        }
    }
}

#[cfg(test)]
mod replication_clock_tests {
    use super::*;
    use crate::reads::testing::Read;
    use culprit_model::{Error, ErrorCode};
    #[test]
    fn denied_uptime_leaves_the_raw_channel_read_available_while_budget_stops_propagate() {
        crate::reads::testing::complete(async {
            let mut denied = Read::with(vec![Err(Error::new(ErrorCode::PermissionDenied, "denied"))]);
            assert!(matches!(StartupClock::observe_uptime(&mut denied).await, Ok(StartupClock::Unavailable)));
            let exhausted = CollectionStop::QueryLimit.error();
            let mut limited = Read::with(vec![Err(exhausted.clone())]);
            assert_eq!(StartupClock::observe_uptime(&mut limited).await.err().unwrap().detail, exhausted.detail);
        });
    }
}
