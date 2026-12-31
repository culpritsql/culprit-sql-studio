use super::*;
use crate::grants::Grants;
use crate::names::{Names, Spelling};
use crate::reads::capture::recipes::rights;
use crate::reads::session::Value;
use crate::reads::{
    Flavor,
    session::{QUERIES_WITH_VALUES, Target},
};
use culprit_model::{
    DatabaseIdentity, SharedResourceIdentity, catalog_key,
    coverage::HiddenRows,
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
    /// How the server's lists have that name, see [`Names`].
    pub spelling: Spelling,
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
    pub(crate) fn names(&self) -> Names<'_> {
        Names { database: &self.database_name, flavor: self.flavor, spelling: &self.spelling }
    }

    pub fn same_source(&self, other: &Self) -> bool {
        self.database == other.database
            && self.database_name == other.database_name
            && self.spelling == other.spelling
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
            spelling: _,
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
    /// What the login may do.
    pub grants: Grants,
    /// Server process lifetime only. Never a reset marker for independently reset digest/table/status counters.
    pub started_second: Option<u64>,
    pub member: Option<SharedResourceIdentity>,
}
impl Metadata {
    /// Whether the server leaves the sessions of others out for this login.
    pub fn hidden_sessions(&self) -> Option<HiddenRows> {
        HiddenRows::of(rights::EVERY_SESSION, self.connection.flavor.platforms(), |right| self.grants.held(right))
    }
    /// Without this right the server refuses the list of InnoDB's transactions, and with it who holds a lock. Where nobody
    /// knows whether the login has it, the read asks for the list, and the server's answer says it.
    pub fn require_every_session(&self) -> Result<()> {
        match self.hidden_sessions() {
            Some(HiddenRows::Lacks(_)) => Err(SourceRefusal::missing_right(rights::PROCESS).into_error()),
            Some(HiddenRows::NotKnown(_)) | None => Ok(()),
        }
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
            && self.grants == other.grants
            && self.started_second == other.started_second
            && self.member == other.member
    }
}
/// Which server and database a read is on. It asks at both ends, and `before` is the answer to the first question. The
/// session keeps its rights on every database until it ends, so only the first question asks for them.
pub async fn read<R: QueryRead>(reader: &mut R, target: Target<'_>, before: Option<&Metadata>) -> Result<Metadata> {
    read_identity(reader, target, IdentityPurpose::Snapshot, before).await
}
/// What the first of these reads sends: who asks and where, which server it is, and what the login may do.
pub const IDENTITY_QUERIES: u32 = QUERIES_WITH_VALUES + 2;
/// The last one knows the rights of the login and when the server started.
pub const CLOSING_IDENTITY_QUERIES: u32 = QUERIES_WITH_VALUES + 1;
pub async fn activity<R: QueryRead>(reader: &mut R, target: Target<'_>, before: Option<&Metadata>) -> Result<Metadata> {
    read_identity(reader, target, IdentityPurpose::Activity, before).await
}
/// The same, and which process of which server answers. A paged read holds that one until its end.
pub async fn process<R: QueryRead>(reader: &mut R, target: Target<'_>, before: Option<&Metadata>) -> Result<Metadata> {
    read_identity(reader, target, IdentityPurpose::Process, before).await
}
#[derive(Clone, Copy)]
enum IdentityPurpose {
    Snapshot,
    Activity,
    Process,
}
impl IdentityPurpose {
    fn names_the_process(self, connection: &ConnectionContext) -> bool {
        match self {
            Self::Snapshot => false,
            Self::Activity => connection.performance_schema,
            // Everybody may read this clock, also while the instrumentation is off.
            Self::Process => true,
        }
    }
}
async fn read_identity<R: QueryRead>(
    reader: &mut R,
    target: Target<'_>,
    purpose: IdentityPurpose,
    before: Option<&Metadata>,
) -> Result<Metadata> {
    let connection = connection_context(reader, target).await?;
    let (started_second, member) = if purpose.names_the_process(&connection) {
        let (started_second, member) = started_member(reader, &connection).await?;
        (Some(started_second), member)
    } else {
        (None, None)
    };
    let grants = match before.filter(|before| before.connection.connection_id == connection.connection_id) {
        Some(before) => before.grants.clone(),
        None => Grants::read(reader, connection.names()).await?,
    };
    Ok(Metadata { connection, grants, started_second, member })
}

/// When the server started, and which one it is. A MariaDB release without a server UID doesn't say which.
async fn started_member<R: QueryRead>(
    reader: &mut R,
    connection: &ConnectionContext,
) -> Result<(u64, Option<SharedResourceIdentity>)> {
    let member = super::instance::member_expression(connection.flavor, &connection.version);
    let answer = one(reader, &crate::instance::started_member_sql(connection.flavor, member), vec![]).await?;
    let name = answer.native_text("native_member")?;
    let member = name.map(|name| super::instance::resource(connection.flavor, &name)).transpose()?;
    Ok((crate::instance::decode_process_started(&answer)?, member))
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
        spelling: Spelling::of(&row, &database_name, flavor),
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
    let clock = one(reader, &crate::instance::process_started_sql(flavor), vec![]).await?;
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
            // MariaDB 12 says a word.
            (vec![("read_only", "OFF".into())], true),
            (vec![("read_only", "ON".into())], false),
            (vec![("read_only", "NO_LOCK".into())], false),
            (vec![("read_only", "NO_LOCK_NO_ADMIN".into())], false),
        ] {
            let target = Target { host: "db.example", port: 3306, database: Some("shop") };
            let mut reader = Read::with(vec![Ok(vec![answer(&settings)])]);
            let read = Metadata {
                connection: crate::reads::testing::complete(connection_context(&mut reader, target)).unwrap(),
                grants: crate::grants::test_support::login("PROCESS"),
                started_second: Some(server::STARTED_SECOND),
                member: None,
            };
            assert_eq!(read.activity_context(&read).unwrap().database_writable, Some(writable), "{settings:?}");
        }
        for (unread, value) in
            [("read_only", Value::Null), ("read_only", "".into()), ("innodb_read_only", Value::UInt(2))]
        {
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
