//! Source-local database authority. Recovery/file GUIDs and native process epochs are never converted to UTC
//! or presented as global host identities. Page availability is an independent diagnostic capability.
use crate::activity::reads::{ActivityContext, IdentityDetail, sql};
use crate::instance;
use crate::resources::session_read::NativeReadWorkIssue;
use crate::rights::{HAS_DATABASE_PERFORMANCE_STATE, HAS_DATABASE_STATE};
use crate::row::{NativeRow, invalid_data, optional_text, text};
use crate::session::{ReadError, SqlServerSession, stops_remaining_reads};
use crate::sql_parameter::SqlParameter;
use culprit_model::{
    Error, ErrorCode, NativeIdentity, ObservationBounds, Result, SharedResourceIdentity, SharedResourceKind,
    SourceFailure, UnplacedAnswer, UtcInstant,
    error::{DatabaseFailure, SourceRefusal},
};
use culprit_protocol::{CollectionStop, NativeReadContext, SourcePartition};
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub(crate) mod instance_batch;
pub mod process;

#[derive(Clone, PartialEq, Eq)]
pub struct Context {
    pub activity: ActivityContext,
    pub database_id: u32,
    pub catalog_database_id: u32,
    pub database_created: String,
    pub physical_database: Option<String>,
    pub database_file_guid: Option<String>,
    pub database_file_create_lsn: Option<String>,
    pub database_guid: Option<String>,
    pub recovery_fork_guid: Option<String>,
    pub instance: Option<instance::Context>,
    pub database_wide: bool,
    pub qualification_error: Option<SourceFailure>,
    /// Who asks, as the server calls it.
    login: Option<String>,
    process: Option<process::ProcessEpoch>,
    connection_generation: Option<u64>,
}
impl Context {
    /// Observe source authority through the caller's existing bounded native reader.
    pub async fn read<R: SqlServerSession>(reader: &mut R, host: &str, port: u16) -> Result<Self> {
        read_initial(reader, host, port, IdentityDetail::Endpoint, Detail::Authority).await.map(|(context, _)| context)
    }
    pub async fn recheck<R: SqlServerSession>(&self, reader: &mut R, host: &str, port: u16) -> Result<Self> {
        read_again(reader, host, port, self, Detail::Authority).await.map(|(context, _)| context)
    }
    /// These bounds describe acquisition, not the lifetime or execution origin of retained native values.
    pub fn completed(&self, after: &Self) -> Result<NativeReadContext> {
        if !self.same_observed_source(after) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let context = NativeReadContext {
            target: self.activity.database.clone().into(),
            partition: self.source_partition()?,
            observed_from: self.activity.at.clone(),
            observed_until: after.activity.at.clone(),
            database_writable: self.activity.writable,
        };
        if !context.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(context)
    }
    /// A database in Azure whose server hides a part of who it is. The database is known by its own ID, and the connection
    /// by its number: it doesn't outlive its server. There is only one primary. A copy has the same ID, so it has to say
    /// which one it is. That proves who answered one read, and also rows that the database keeps. It doesn't prove that two
    /// reads reached one run of one server.
    fn is_known_by_its_database(&self) -> bool {
        self.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE
            && !self.is_qualified()
            && self.qualification_error.is_none()
            && self.activity.writable.is_some_and(|writable| writable || self.azure_member().is_some())
            && self.activity.database.incarnation.is_some()
            && self.physical_database.is_some()
            && self.connection_generation.is_some_and(|generation| generation != 0)
    }
    /// For a read that needs one server for its own time only.
    pub fn require_database(&self) -> Result<()> {
        self.require_server()?;
        if self.is_qualified() || self.is_known_by_its_database() {
            return Ok(());
        }
        Err(match self.unplaced() {
            Some(answer) => SourceRefusal::hidden_server(&answer).into_error(),
            None => CollectionStop::SourceUnavailable.error(),
        })
    }
    /// What such a read records as its place and time.
    pub fn database_read(&self, observed_until: &str) -> Result<NativeReadContext> {
        let is_only_one = self.activity.writable == Some(true) && self.is_known_by_its_database();
        let partition = if is_only_one { SourcePartition::Target } else { self.source_partition()? };
        let context = NativeReadContext {
            target: self.activity.database.clone().into(),
            partition,
            observed_from: self.activity.at.clone(),
            observed_until: observed_until.into(),
            database_writable: self.activity.writable,
        };
        context.is_valid().then_some(context).ok_or_else(invalid_data)
    }
    /// Whether the same server answered such a read from its start to its end.
    pub fn same_server_for_database(&self, after: &Self) -> bool {
        self.same_observed_source(after) && ObservationBounds::new(&self.activity.at, &after.activity.at).is_some()
    }
    pub fn matches_frame(&self, frame: &ActivityContext) -> bool {
        self.activity.edition == frame.edition
            && self.activity.major == frame.major
            && self.activity.database.database == frame.database.database
            && self.activity.writable == frame.writable
            && self.activity.replica_id == frame.replica_id
            && self.activity.request_page_server_read_capability == frame.request_page_server_read_capability
            && frame.epoch.as_ref().is_none_or(|epoch| self.activity.epoch.as_ref() == Some(epoch))
    }
    pub fn require_azure_primary(&self) -> Result<()> {
        if self.activity.edition != crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::Unsupported,
                culprit_model::t!("collection.azure_sql_only"),
            ));
        }
        crate::row::require_primary(self.activity.writable)
    }
    pub fn same_source(&self, other: &Self) -> bool {
        self.is_qualified() && other.is_qualified() && self.same_observed_source(other)
    }
    pub fn same_observed_source(&self, other: &Self) -> bool {
        self.activity.same_source(&other.activity)
            && self.database_id == other.database_id
            && self.catalog_database_id == other.catalog_database_id
            && self.database_created == other.database_created
            && self.physical_database == other.physical_database
            && self.database_file_guid == other.database_file_guid
            && self.database_file_create_lsn == other.database_file_create_lsn
            && self.database_guid == other.database_guid
            && self.recovery_fork_guid == other.recovery_fork_guid
            && self.instance == other.instance
            && self.process == other.process
            && self.connection_generation == other.connection_generation
    }
    pub fn is_qualified(&self) -> bool {
        self.qualification_error.is_none() && self.activity.writable.is_some() && self.native_identity().is_ok()
    }
    /// Without an answer from the views about the running server, nobody knows which server the rows are from. That is
    /// what the server refused, and it doesn't make it another one.
    pub fn require_server(&self) -> Result<()> {
        match self.qualification_error.as_ref().map(SourceFailure::code) {
            Some(ErrorCode::PermissionDenied) => {
                let refused = Error::database(ErrorCode::PermissionDenied, DatabaseFailure::Permission, None);
                let ActivityContext { edition, major, .. } = self.activity;
                Err(instance::without_server_state(refused, edition, major, self.login.as_deref()))
            }
            Some(_) => Err(CollectionStop::SourceUnavailable.error()),
            None => Ok(()),
        }
    }
    /// For a read about the requests of other logins.
    pub fn require_other_logins(&self) -> Result<()> {
        if self.database_wide {
            return Ok(());
        }
        let ActivityContext { edition, major, .. } = self.activity;
        let login = self.login.as_deref().unwrap_or(instance::UNKNOWN_LOGIN);
        Err(ActivityContext::hides_other_logins(&crate::probe::monitoring_grant(edition, major, login, login)))
    }
    pub fn native_identity(&self) -> Result<NativeIdentity> {
        let identity = if self.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
            NativeIdentity::new(self.activity.database.incarnation.as_ref().ok_or_else(invalid_data)?)
                .qualified("kind", crate::replica::LOGICAL_DATABASE)
                .qualified("physical_database_guid", self.physical_database.as_ref().ok_or_else(invalid_data)?)
                .qualified("replica_id", self.azure_member().ok_or_else(invalid_data)?.id)
                .qualified("process_epoch", self.process.as_ref().ok_or_else(invalid_data)?.key()?)
        } else {
            let mut identity = NativeIdentity::new(self.database_id.to_string())
                .qualified("kind", "sql-server-local-database-recovery-epoch")
                .qualified("database_created_without_offset", &self.database_created)
                .qualified("database_file_guid", self.database_file_guid.as_ref().ok_or_else(invalid_data)?)
                .qualified("database_guid", self.database_guid.as_ref().ok_or_else(invalid_data)?)
                .qualified("recovery_fork_guid", self.recovery_fork_guid.as_ref().ok_or_else(invalid_data)?)
                .qualified("instance_epoch", self.instance.as_ref().ok_or_else(invalid_data)?.capture_epoch()?);
            if let Some(lsn) = &self.database_file_create_lsn {
                identity = identity.qualified("database_file_create_lsn", lsn);
            }
            identity
        };
        if !identity.is_valid() {
            return Err(invalid_data());
        }
        Ok(identity)
    }
    /// This is a CURRENT retained-history reader fence, not the member/epoch of any historical sample.
    /// It names a member only on Hyperscale, where the samples name their replica too.
    pub fn readable_resource_history_reader(&self) -> Result<NativeReadContext> {
        if self.activity.edition != crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE
            || self.activity.writable != Some(false)
            || self.activity.database.incarnation.is_none()
            || self.physical_database.is_none()
            || self.connection_generation.is_none_or(|generation| generation == 0)
        {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        let process = self.process.as_ref().ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
        let context = NativeReadContext {
            target: self.activity.database.clone().into(),
            partition: SourcePartition::InstanceLocal {
                member: self.source_instance().filter(|_| self.activity.replica_id.is_some()),
                epoch: Some(process.key()?),
            },
            observed_from: self.activity.at.clone(),
            observed_until: self.activity.at.clone(),
            database_writable: Some(false),
        };
        context.is_valid().then_some(context).ok_or_else(invalid_data)
    }
    pub fn capture_context(&self) -> Result<ActivityContext> {
        let mut context = self.activity.clone();
        if self.is_qualified() {
            // database_guid can be duplicated by copying/attaching a database. Preserve it in the local
            // authority token; DatabaseIdentity::incarnation would instead promote it to a global namespace.
            let identity = self.native_identity()?;
            context.epoch = Some(identity.key()?);
        } else {
            context.epoch = None;
        }
        Ok(context)
    }

    /// When the process started that answered.
    pub fn server_started_at(&self) -> Option<UtcInstant> {
        let instance = self.instance.as_ref().map(instance::Context::ran_for_ms);
        let ran_for = instance.or_else(|| self.process.as_ref().map(process::ProcessEpoch::ran_for_ms))?;
        process::started_at(&self.activity.at, ran_for)
    }

    fn azure_member(&self) -> Option<NativeIdentity> {
        let ActivityContext { replica_id, database_edition, writable, .. } = &self.activity;
        crate::replica::member(replica_id.as_deref(), database_edition.as_deref(), *writable)
    }

    /// What Azure SQL Database didn't say about the member or its process.
    pub fn unplaced(&self) -> Option<UnplacedAnswer> {
        if self.activity.edition != crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
            return None;
        }
        let tier = self.activity.database_edition.as_deref();
        if self.activity.writable.is_some() && self.azure_member().is_none() {
            return Some(UnplacedAnswer::new("ReplicaID", tier));
        }
        let right = if self.database_wide { "##MS_ServerStateReader##" } else { "VIEW DATABASE STATE" };
        self.process.is_none().then(|| UnplacedAnswer::new("sqlserver_start_time", tier).needs(right))
    }

    pub fn source_instance(&self) -> Option<SharedResourceIdentity> {
        if self.activity.edition != crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
            return self.instance.as_ref().map(|instance| instance.identity.clone());
        }
        let identity = SharedResourceIdentity {
            engine: culprit_mssql_portable::ID,
            kind: SharedResourceKind::Node,
            namespace: NativeIdentity::new(self.activity.database.incarnation.as_ref()?)
                .qualified("kind", crate::replica::LOGICAL_DATABASE),
            native: self.azure_member()?,
        };
        identity.is_valid().then_some(identity)
    }

    pub fn source_partition(&self) -> Result<SourcePartition> {
        Ok(SourcePartition::InstanceLocal { member: self.source_instance(), epoch: self.capture_context()?.epoch })
    }

    /// This database's server read as the process of its pool. A process serves one pool, and a database that leaves the
    /// pool gets another process, so the start of the process says whether it is still the same pool.
    pub fn partition_of_pool(&self, pool: &SharedResourceIdentity) -> Result<SourcePartition> {
        let process = self.process.as_ref().ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
        Ok(crate::resources::pool::partition_of(pool, Some(&process.key()?)))
    }

    pub fn connection_changed(&self, other: &Self) -> bool {
        self.connection_generation != other.connection_generation
    }

    pub fn connection_generation(&self) -> Option<u64> {
        self.connection_generation
    }

    /// Only the currently held lease can continue this original local acquisition; retired None is not reuse.
    pub fn check_transport(&self, current: Option<u64>) -> Result<()> {
        if self.connection_generation.is_none_or(|generation| generation == 0 || current != Some(generation)) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub enum Detail {
    Authority,
    /// Activity request counters need their native column capability; unrelated authority reads do not.
    Activity,
    PageLookup,
    /// Native task-space permissions share the same source authority point.
    TaskSpace,
}

pub async fn read_initial<R: SqlServerSession>(
    reader: &mut R,
    host: &str,
    port: u16,
    identity: IdentityDetail,
    detail: Detail,
) -> Result<(Context, NativeRow)> {
    reader.observe_session_work(crate::session_work::Observation::Started);
    let result = read_initial_context(reader, host, port, identity, detail).await;
    observe_context_result(reader, result)
}

async fn read_initial_context<R: SqlServerSession>(
    reader: &mut R,
    host: &str,
    port: u16,
    identity: IdentityDetail,
    detail: Detail,
) -> Result<(Context, NativeRow)> {
    if identity == IdentityDetail::AzureDatabase {
        return read_projection(reader, Address { host, port }, identity, None, None, detail).await;
    }
    let platform = instance::observe(reader).await?;
    let connection_generation = reader.connection_generation();
    if platform.edition != crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE && !platform.supports_instance() {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    let observed = platform.context_or_refusal(reader).await;
    // Capture after the successful first platform read: an initially unacquired reader may legitimately
    // obtain its first client there. A retired optional read cannot authorize a replacement projection.
    if connection_generation != reader.connection_generation() {
        return Err(observed.err().unwrap_or_else(|| CollectionStop::SourceChanged.error()));
    }
    let (instance, error) = match observed {
        Ok(context) => (context, None),
        Err(error) if stops_remaining_reads(&error) => return Err(error),
        Err(error) => (None, Some(SourceFailure::of(&error, crate::rights::SERVER_STATE.named))),
    };
    let identity = IdentityDetail::for_native_edition(platform.edition);
    let mut result = read_projection(reader, Address { host, port }, identity, instance, error, detail).await?;
    if connection_generation != reader.connection_generation() {
        result.0.instance = None;
        result.0.qualification_error = Some(ErrorCode::ConnectionFailed.into());
    }
    validate_platform(&platform, &result.0)?;
    Ok(result)
}
fn validate_platform(platform: &instance::Observation, owner: &Context) -> Result<()> {
    if owner.activity.edition != platform.edition
        || owner.activity.major != platform.major
        || ObservationBounds::new(&platform.observed_at, &owner.activity.at).is_none()
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    Ok(())
}
pub async fn read_again<R: SqlServerSession>(
    reader: &mut R,
    host: &str,
    port: u16,
    initial: &Context,
    detail: Detail,
) -> Result<(Context, NativeRow)> {
    reader.observe_session_work(crate::session_work::Observation::Started);
    let result = match IdentityDetail::for_native_edition(initial.activity.edition) {
        IdentityDetail::AzureDatabase => {
            read_projection(reader, Address { host, port }, IdentityDetail::AzureDatabase, None, None, detail).await
        }
        IdentityDetail::Endpoint => read_initial_context(reader, host, port, IdentityDetail::Endpoint, detail).await,
    };
    observe_context_result(reader, result)
}
fn observe_context_result<R: SqlServerSession>(
    reader: &mut R,
    result: Result<(Context, NativeRow)>,
) -> Result<(Context, NativeRow)> {
    match &result {
        Ok((context, row)) => crate::session_work::observe(reader, context, row),
        Err(_) => reader.observe_session_work(crate::session_work::Observation::Unavailable(
            NativeReadWorkIssue::NativeScopeUnqualified,
        )),
    }
    result
}
struct Address<'a> {
    host: &'a str,
    port: u16,
}
async fn read_projection<R: SqlServerSession>(
    reader: &mut R,
    address: Address<'_>,
    identity: IdentityDetail,
    instance: Option<instance::Context>,
    qualification_error: Option<SourceFailure>,
    detail: Detail,
) -> Result<(Context, NativeRow)> {
    let rows = reader
        .query(&query(identity, detail), vec![SqlParameter::Integer(1)], 1)
        .await
        .map_err(ReadError::into_error)?;
    projection(reader, address, identity, instance, qualification_error, rows)
}
fn projection<R: SqlServerSession>(
    reader: &R,
    address: Address<'_>,
    identity: IdentityDetail,
    instance: Option<instance::Context>,
    qualification_error: Option<SourceFailure>,
    rows: Vec<NativeRow>,
) -> Result<(Context, NativeRow)> {
    let row = crate::database_identity::current_database_row(&rows, identity)?;
    let mut context = decode(row, address.host, address.port, identity, instance, qualification_error)?;
    context.connection_generation = reader.connection_generation();
    Ok((context, rows.into_iter().next().ok_or_else(invalid_data)?))
}

pub fn decode(
    row: &NativeRow,
    host: &str,
    port: u16,
    identity: IdentityDetail,
    instance: Option<instance::Context>,
    qualification_error: Option<SourceFailure>,
) -> Result<Context> {
    let (activity, database_wide) = ActivityContext::observed(row, host, port, identity)?;
    let database_id = crate::row::code::<u32>(row, "selected_database_id")?;
    if !(1..=i16::MAX as u32).contains(&database_id) {
        return Err(invalid_data());
    }
    let catalog_database_id = crate::row::code::<u32>(row, "catalog_database_id")?;
    if catalog_database_id == 0
        || i32::try_from(catalog_database_id).is_err()
        || text(row, "catalog_database_name")? != activity.database.database
        || (activity.edition != crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE
            && catalog_database_id != database_id)
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    let process = process::ProcessEpoch::decode(row)?;
    let context = Context {
        activity,
        database_id,
        catalog_database_id,
        database_created: crate::sql_time::native_time(&text(row, "database_created_without_offset")?)?,
        physical_database: if identity == IdentityDetail::AzureDatabase {
            optional_text(row, "physical_incarnation")?
        } else {
            None
        },
        database_file_guid: optional_text(row, "database_file_guid")?,
        database_file_create_lsn: optional_text(row, "database_file_create_lsn")?,
        database_guid: optional_text(row, "database_guid")?,
        recovery_fork_guid: optional_text(row, "recovery_fork_guid")?,
        instance,
        database_wide,
        qualification_error,
        login: optional_text(row, "reader_login")?,
        process,
        connection_generation: None,
    };
    Ok(context)
}

/// The server shows this to every login, whatever else it refuses.
pub(crate) const ITS_OWN_SESSION: &str = "sys.dm_exec_sessions collector ON collector.session_id=@@SPID";

pub fn query(identity: IdentityDetail, detail: Detail) -> String {
    // recovery_status is documented only for boxed SQL Server/MI. Native product selection happens before
    // this SQL is constructed; an Azure database never parses an unsupported catalog reference.
    let (recovery, join) = if identity == IdentityDetail::AzureDatabase {
        ("CAST(NULL AS varchar(36)) AS database_guid,CAST(NULL AS varchar(36)) AS recovery_fork_guid", "")
    } else {
        // A login without `VIEW ANY DATABASE` still sees the row of its own database in this view. That was seen on SQL
        // Server 2022, it isn't documented. Without the row there is no `database_guid`, and the identity can't be proven.
        (
            "CONVERT(varchar(36),recovery.database_guid) AS database_guid,CONVERT(varchar(36),recovery.recovery_fork_guid) AS recovery_fork_guid",
            "LEFT JOIN sys.database_recovery_status recovery ON recovery.database_id=sd.database_id",
        )
    };
    let page = match detail {
        Detail::Authority | Detail::Activity => String::new(),
        Detail::TaskSpace => format!(",{} AS task_space_permission", crate::activity::reads::visibility::SERVER_STATE),
        Detail::PageLookup => {
            format!(
                ",CASE WHEN OBJECT_ID('sys.dm_db_page_info') IS NOT NULL THEN 1 ELSE 0 END AS page_info_available,CASE WHEN {HAS_DATABASE_STATE}=1 OR {HAS_DATABASE_PERFORMANCE_STATE}=1 THEN 1 ELSE 0 END AS page_permission"
            )
        }
    };
    let rows = format!(
        r#"SELECT CAST(NULL AS int) AS session_id,
 {current_database_id} AS selected_database_id,sd.database_id AS catalog_database_id,sd.name AS catalog_database_name,CONVERT(varchar(40),CAST(sd.create_date AS datetime2),126) AS database_created_without_offset,
 CONVERT(varchar(36),df.file_guid) AS database_file_guid,CONVERT(varchar(30),df.create_lsn) AS database_file_create_lsn,
 {recovery},{process_columns}{page},
 collector.session_id AS collector_session_id,
 CONVERT(varchar(40),CAST(collector.login_time AS datetime2),126) AS collector_login_without_offset,
 collector.cpu_time AS collector_cpu_ms,collector.reads AS collector_reads,
 collector.logical_reads AS collector_logical_reads,collector.writes AS collector_dirty_marks,
 collector.memory_usage AS collector_memory_pages
 FROM sys.databases sd LEFT JOIN sys.database_files df ON df.file_id=1 AND df.type=0
 LEFT JOIN {ITS_OWN_SESSION}
 {join} WHERE {catalog_predicate}"#,
        current_database_id = crate::database_identity::catalog::CURRENT_DATABASE_ID,
        catalog_predicate = crate::database_identity::catalog::predicate("sd"),
        process_columns =
            if identity == IdentityDetail::AzureDatabase { process::COLUMNS } else { process::UNAVAILABLE_COLUMNS }
    );
    let query = match detail {
        Detail::Authority => sql::frame_query(&rows, identity),
        Detail::Activity | Detail::PageLookup | Detail::TaskSpace => sql::request_frame_query(&rows, identity),
    };
    if identity == IdentityDetail::AzureDatabase { format!("{}{query}", process::AZURE_READ) } else { query }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod read_tests;
