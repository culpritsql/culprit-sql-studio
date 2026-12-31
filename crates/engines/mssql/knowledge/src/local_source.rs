//! Source-local database authority. Recovery/file GUIDs and native process epochs are never converted to UTC
//! or presented as global host identities. Page availability is an independent diagnostic capability.
use crate::activity::FRAME_CLOCK;
use crate::activity::reads::{ActivityContext, IdentityDetail, census_scope::CensusScope, sql};
use crate::instance;
use crate::resources::session_read::NativeReadWorkIssue;
use crate::rights::{HAS_DATABASE_PERFORMANCE_STATE, HAS_DATABASE_STATE};
use crate::row::{NativeRow, invalid_data, optional_text, text};
use crate::session::{ReadError, SqlServerSession, stops_remaining_reads};
use crate::sql_parameter::SqlParameter;
use culprit_model::{
    Error, ErrorCode, NativeActivityIdentity, NativeIdentity, ObservationBounds, Result, SharedResourceIdentity,
    SharedResourceKind, SourceFailure, UnplacedAnswer, UtcInstant,
    coverage::HiddenStart,
    error::{DatabaseFailure, SourceRefusal},
};
use culprit_protocol::{
    CollectionStop, LocalResourceReadScope, NativeReadContext, SourcePartition, source_read::SourceReadExecutionScope,
};
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
mod hidden;
pub(crate) mod instance_batch;
mod logins;
pub mod process;
pub use hidden::HiddenServer;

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
    /// Whether the server's local time was UTC. It says only in local time when a session logged in.
    clock_is_utc: bool,
    /// Since when the collector's own connection is open.
    connected_since: Option<UtcInstant>,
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
        (self.is_qualified() || self.is_known_by_its_database()).then_some(()).ok_or_else(|| self.hidden_server())
    }
    /// The same server for a read that needs it for its own time only.
    pub fn same_database(&self, after: &Self) -> bool {
        self.require_database().is_ok() && after.require_database().is_ok() && self.same_observed_source(after)
    }
    /// For a read that needs one run of the server, for example because it compares two answers of its views.
    pub fn require_run(&self) -> Result<()> {
        self.require_server()?;
        self.is_qualified().then_some(()).ok_or_else(|| self.hidden_server())
    }
    /// For a question about a run that the caller compares with this one. It names a right that hides the run. If something
    /// else is missing, no right would show it, and the caller finds that this isn't the run it asks about.
    pub fn require_shown_run(&self) -> Result<()> {
        self.require_server()?;
        self.unplaced().map_or(Ok(()), |_| Err(self.hidden_server()))
    }
    /// For a question about a session, see [`Self::follows_sessions`].
    pub fn require_sessions(&self) -> Result<()> {
        self.require_server()?;
        (self.is_qualified() || self.follows_sessions()).then_some(()).ok_or_else(|| self.hidden_server())
    }
    /// For a question about a session that another read has named. If that read says when the server was started, this one
    /// has to say it too.
    pub fn require_session_of(&self, original: &SourcePartition) -> Result<()> {
        match original.hidden_part() {
            Some(_) => self.require_sessions(),
            None => self.require_run(),
        }
    }
    /// For a question about another read of this server. It names the right for the start if the question knows the start of
    /// its server and this one hides it now.
    pub fn require_place(&self, asked: &LocalResourceReadScope) -> Result<()> {
        self.require_server()?;
        if asked.is_place_of(&self.answered(asked, self)?) {
            return Ok(());
        }
        if asked.without_start.is_none() {
            self.require_shown_run()?;
        }
        Err(CollectionStop::SourceChanged.error())
    }
    /// The same for a question that can also be about the whole server. That never hides its start.
    pub fn require_source(&self, asked: &SourceReadExecutionScope) -> Result<()> {
        let Some(asked) = asked.local() else {
            let here = CensusScope::from_subject(&asked.subject())?.native_context(self, self)?;
            return asked.is_place_of(&here).then_some(()).ok_or_else(|| CollectionStop::SourceChanged.error());
        };
        self.require_place(asked)
    }
    /// The same server, and a session that it named before is still the same one.
    pub fn same_sessions(&self, after: &Self) -> bool {
        let follows = self.follows_sessions() && after.follows_sessions();
        self.same_source(after) || follows && self.same_server_for_database(after)
    }
    /// What it hides, with the right that shows it.
    fn hidden_server(&self) -> Error {
        match self.unplaced() {
            Some(answer) => SourceRefusal::hidden_server(&answer).into_error(),
            None => CollectionStop::SourceUnavailable.error(),
        }
    }
    /// Whether the server hides only when it was started. SQL Server never gives two sessions the same number and the same
    /// time of login, so its sessions can be followed without the start, as long as one copy alone has this name.
    fn follows_sessions(&self) -> bool {
        self.is_known_by_its_database()
            && self.process.is_none()
            && self.database_wide
            && self.source_partition().is_ok_and(|partition| {
                crate::replica::names_one_copy(&self.activity.database.clone().into(), &partition)
            })
    }
    /// The place and the time of an answer that was read from here to `after`. A question about what the database keeps
    /// can be about the only one that takes writes, and then its answer names no server either.
    pub fn answered(&self, asked: &LocalResourceReadScope, after: &Self) -> Result<NativeReadContext> {
        let read = self.completed(after)?;
        if asked.names_only_its_database() { self.database_read(&read.observed_until) } else { Ok(read) }
    }
    /// What such a read records as its place and time.
    pub fn database_read(&self, observed_until: &str) -> Result<NativeReadContext> {
        self.read_of(self.database_partition()?, observed_until)
    }
    fn database_partition(&self) -> Result<SourcePartition> {
        let is_only_one = self.activity.writable == Some(true) && self.is_known_by_its_database();
        if is_only_one { Ok(SourcePartition::Target) } else { self.source_partition() }
    }
    /// The same for a read whose rows name sessions. An incident can follow them on one copy of the database, so the read
    /// says which one it was, also if that hides its start.
    pub fn sessions_read(&self, observed_until: &str) -> Result<NativeReadContext> {
        self.read_of(self.sessions_partition()?, observed_until)
    }
    /// Whose sessions, queues and other rows of the running server such a read has.
    pub fn sessions_partition(&self) -> Result<SourcePartition> {
        if self.follows_sessions() { self.source_partition() } else { self.database_partition() }
    }
    fn read_of(&self, partition: SourcePartition, observed_until: &str) -> Result<NativeReadContext> {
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
    /// For a read of Azure SQL Database that can do without a part of who its server is. A copy has to say which one it is.
    pub fn require_azure(&self) -> Result<()> {
        if self.activity.edition != crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::Unsupported,
                culprit_model::t!("collection.azure_sql_only"),
            ));
        }
        if self.activity.writable == Some(true) { Ok(()) } else { self.require_database() }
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
                Err(self.refused(Error::database(ErrorCode::PermissionDenied, DatabaseFailure::Permission, None)))
            }
            Some(_) => Err(CollectionStop::SourceUnavailable.error()),
            None => Ok(()),
        }
    }
    /// The server said who asks before it refused, so the error can say what this login lacks.
    pub fn refused(&self, error: Error) -> Error {
        if !error.is_about_a_right() {
            return error;
        }
        let ActivityContext { edition, major, .. } = self.activity;
        instance::without_server_state(error, edition, major, self.login.as_deref())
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
    /// The name of the database for what it keeps itself, such as its pages. It has no run of the server if that hides when
    /// it started.
    pub fn kept_identity(&self) -> Result<NativeIdentity> {
        if self.is_known_by_its_database() { self.azure_copy() } else { self.native_identity() }
    }
    fn azure_copy(&self) -> Result<NativeIdentity> {
        Ok(NativeIdentity::new(self.activity.database.incarnation.as_ref().ok_or_else(invalid_data)?)
            .qualified("kind", crate::replica::LOGICAL_DATABASE)
            .qualified("physical_database_guid", self.physical_database.as_ref().ok_or_else(invalid_data)?)
            .qualified("replica_id", self.azure_member().ok_or_else(invalid_data)?.id))
    }
    pub fn native_identity(&self) -> Result<NativeIdentity> {
        let identity = if self.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
            self.azure_copy()?.qualified("process_epoch", self.process.as_ref().ok_or_else(invalid_data)?.key()?)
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
    /// It names a member on Hyperscale, where the samples name their replica too, and where nothing else says who reads,
    /// because the server hides its start.
    pub fn readable_resource_history_reader(&self) -> Result<NativeReadContext> {
        if self.activity.edition != crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE
            || self.activity.writable != Some(false)
            || self.activity.database.incarnation.is_none()
            || self.physical_database.is_none()
            || self.connection_generation.is_none_or(|generation| generation == 0)
        {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        if self.process.is_none() {
            self.require_database()?;
        }
        let epoch = self.process.as_ref().map(process::ProcessEpoch::key).transpose()?;
        let member = self.source_instance().filter(|_| self.activity.replica_id.is_some() || epoch.is_none());
        let context = NativeReadContext {
            target: self.activity.database.clone().into(),
            partition: SourcePartition::InstanceLocal { member, epoch },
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

    /// What a poll says that was read from here to `after`, if its sessions can be followed although the start is hidden.
    pub fn hidden_start(&self, after: &Self, sessions: &[&NativeActivityIdentity]) -> Result<Option<HiddenStart>> {
        if !self.follows_sessions() || !after.follows_sessions() {
            return Ok(None);
        }
        if !self.same_server_for_database(after) {
            return Err(CollectionStop::SourceChanged.error());
        }
        // The name of the writable copy goes to another server after a failover. The connection of the collector ends with
        // that, and somebody else's session can have been there while that server was only read.
        let names_the_server = self.activity.replica_id.is_some();
        let others = sessions.iter().filter(|_| names_the_server).filter_map(|session| logins::other(self, session));
        let ran_since = self.connected_since.clone().into_iter().chain(others).min();
        Ok(self.unplaced().map(|answer| HiddenStart { answer, ran_since }))
    }

    /// Tell whoever approved a question which server answers it, and why that hides its start. The description of a read in
    /// pages can't say the reason, because it comes before the rows.
    pub fn tell_approval(&self, reader: &impl SqlServerSession, read: &NativeReadContext) -> Result<()> {
        reader.read_binding().map_or(Ok(()), |approval| {
            approval.bind_server(read, self.unplaced().as_ref(), reader.connection_generation())
        })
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
        let process = self.process.as_ref().ok_or_else(|| self.hidden_server())?;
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
        return read_projection(reader, Address { host, port }, identity, None, None, &query(identity, detail)).await;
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
    let sql = query(identity, detail);
    let mut result = read_projection(reader, Address { host, port }, identity, instance, error, &sql).await?;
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
            let identity = IdentityDetail::AzureDatabase;
            read_projection(reader, Address { host, port }, identity, None, None, &query(identity, detail)).await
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
    sql: &str,
) -> Result<(Context, NativeRow)> {
    let rows =
        reader.query(sql, vec![SqlParameter::Integer(1)], 1).await.map_err(ReadError::into_error).map_err(|error| {
            match identity {
                IdentityDetail::AzureDatabase => crate::database_identity::refused(error),
                IdentityDetail::Endpoint => error,
            }
        })?;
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
        clock_is_utc: logins::clock_is_utc(row),
        connected_since: logins::own(row),
    };
    Ok(context)
}

/// The server shows this to every login, whatever else it refuses.
pub(crate) const ITS_OWN_SESSION: &str = "sys.dm_exec_sessions collector ON collector.session_id=@@SPID";

/// Only a proof for a question about tempdb says anything about spools.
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
        Detail::Activity => sql::request_frame_query(&rows, identity),
        // The question has to answer while nobody gets a page of tempdb, and so has its proof.
        Detail::PageLookup | Detail::TaskSpace => {
            format!("{FRAME_CLOCK}{}", sql::request_frame_without_tempdb(&rows, identity, ""))
        }
    };
    if identity == IdentityDetail::AzureDatabase { format!("{}{query}", process::AZURE_READ) } else { query }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod read_tests;
