//! Explicit current execution-grant evidence over the same activity context, generations and SQL guards as Live.
//! These DMV rows are not an atomic snapshot. A native reservation is not proof that its current statement caused
//! another request's wait, and absent/masked Resource Governor identifiers never become Azure pool identities.
//! https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-exec-query-memory-grants-transact-sql
mod declared;
pub mod fields;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod focus;
pub mod resource;
pub mod sql;
pub mod workload_group;
pub use declared::{CurrentRequestMemory, FocusedRequestMemory};

use super::census_scope::CensusScope;
use super::{ActivityContext, ActivityFrame, ActivityReader, ActivityRecord, IdentityDetail, rows};
use crate::request_work::memory::NativeExecutionGrant;
use crate::request_work::memory::{
    ExecutionGrantQueue, ExecutionGrantResourceObservation, ExecutionGrantState, GrantStatementRelationship,
    MAX_REQUEST_MEMORY_OBSERVATIONS, MssqlStoredTempdbDataLimits, MssqlWorkloadGroupTempdbObservation,
    RequestGrantAssociation,
    capture::GrantLookup,
    choice::{Choice, Reservation, listed_at_most},
    queue::{QueuePlace, Queues},
};
use crate::request_work::{participant::measured_in, works_there};
use crate::row::{
    NativeRow, RowError, decode_row, decode_rows, integer, invalid_data, optional_boolean, optional_count,
    optional_counter, optional_text,
};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::coverage::{UnfitRows, UnreadCount};
use culprit_model::plan::DefinitionPayload;
use culprit_model::{Counter, NativeIdentity, Result, SharedResourceKind};
use culprit_mssql_portable::Handle;
use culprit_protocol::activity::{ActivityDetailStatus, fitting_parts};
use culprit_protocol::{CollectionStop, NativeReadContext};
use std::collections::{BTreeMap, BTreeSet};

const NATIVE_EDITIONS: &[i64] = crate::platform::CATALOG_EDITIONS;

pub struct MemoryFrame {
    pub owner: crate::local_source::Context,
    /// Whom the question is about.
    pub scope: CensusScope,
    pub context: ActivityContext,
    pub complete_scope: bool,
    /// Set if there were more requests than the read describes.
    choice: Option<Choice>,
    activity: ActivityFrame,
    grants: Vec<NativeExecutionGrant>,
    /// The columns whose number a grant or its request lacks.
    unread: BTreeMap<NativeIdentity, Vec<String>>,
    /// The grants that were left out because their rows can't be true.
    unfit_rows: Vec<UnfitRows>,
}
pub struct MemoryCapture {
    pub owner: crate::local_source::Context,
    /// Whom the question is about.
    pub scope: CensusScope,
    pub context: ActivityContext,
    pub complete_scope: bool,
    /// Set if there were more requests than the read describes.
    pub choice: Option<Choice>,
    pub observations: Vec<NativeExecutionGrant>,
    pub unread_counts: Vec<UnreadCount>,
    pub unfit_rows: Vec<UnfitRows>,
}
/// A grant, its request if the two belong together, and the columns whose number they lack.
type Listed = (NativeExecutionGrant, Option<ActivityRecord>, Vec<String>);

impl MemoryFrame {
    pub fn grants(&self) -> &[NativeExecutionGrant] {
        &self.grants
    }
    pub fn activity(&self) -> &ActivityFrame {
        &self.activity
    }

    pub fn finish(mut self) -> Result<MemoryCapture> {
        let choice = self.choice.take();
        let unfit_rows = std::mem::take(&mut self.unfit_rows);
        let context = self.context.clone();
        let owner = self.owner.clone();
        let scope = self.scope.clone();
        let complete_scope = self.complete_scope;
        let unread_counts =
            crate::row::unread_counts(self.grants.iter().filter_map(|grant| self.unread.get(&grant.identity)));
        let observations = self.into_observations()?;
        Ok(MemoryCapture { context, owner, scope, complete_scope, choice, observations, unread_counts, unfit_rows })
    }
    pub fn into_observations(self) -> Result<Vec<NativeExecutionGrant>> {
        let mut requests = self
            .activity
            .records
            .into_iter()
            .map(ActivityRecord::into_redacted_point)
            .map(|request| (request.key.clone(), request))
            .collect::<BTreeMap<_, _>>();
        self.grants
            .into_iter()
            .map(|mut grant| {
                if let Some(before) = &grant.request {
                    let current = requests.remove(&before.key).ok_or_else(invalid_data)?;
                    grant.statement_relationship = if matches!(current.statement, DefinitionPayload::Available { .. }) {
                        GrantStatementRelationship::ObservedCurrentStatement
                    } else {
                        GrantStatementRelationship::Unresolved
                    };
                    grant.request = Some(current);
                }
                if !grant.is_valid() {
                    return Err(invalid_data());
                }
                Ok(grant)
            })
            .collect()
    }
}

impl<R: SqlServerSession> ActivityReader<R> {
    pub async fn capture_memory(&mut self, scope: CensusScope) -> Result<MemoryCapture> {
        let mut frame = self.observe_memory(scope).await?;
        self.enrich_memory(&mut frame).await?;
        frame.finish()
    }
    pub async fn observe_memory(&mut self, scope: CensusScope) -> Result<MemoryFrame> {
        self.observe_memory_for(scope, None).await
    }
    async fn observe_memory_for(&mut self, scope: CensusScope, focus: Option<&GrantLookup>) -> Result<MemoryFrame> {
        if self.observed {
            return Err(invalid_data());
        }
        self.observed = true;
        let (initial, native_context) = super::database_context::read_initial_as(
            self,
            IdentityDetail::Endpoint,
            crate::local_source::Detail::Activity,
        )
        .await?;
        if !initial.database_wide {
            return Err(ActivityContext::visibility_error(&native_context, &initial.activity)?);
        }
        if initial.activity.writable.is_none() {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::Unsupported,
                culprit_model::t!("collection.unsupported"),
            ));
        }
        let identity = IdentityDetail::for_native_edition(initial.activity.edition);
        if self.options.identity == IdentityDetail::AzureDatabase && identity != IdentityDetail::AzureDatabase {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::Unsupported,
                culprit_model::t!("collection.azure_sql_only"),
            ));
        }
        match focus {
            Some(focus) => {
                super::participants::matches_owner(focus.origin.as_origin(), focus.epoch.as_deref(), &initial)?;
            }
            None => scope.validate_authority(Some(&initial), initial.connection_generation())?,
        }
        if let Some(expected) = focus.and_then(|focus| focus.execution.as_ref()) {
            initial.require_source(expected)?;
        }
        let layout = fields::Layout::read(&mut self.io, &initial).await?;
        let limit = (self.options.budget.max_snapshot_rows as usize).min(MAX_REQUEST_MEMORY_OBSERVATIONS);
        let asked_about = SqlParameter::Integer(scope.native_parameter());
        let observation = |described| {
            sql::observation(&layout, identity, initial.activity.request_page_server_read_capability, described)
        };
        let most = SqlParameter::Integer((limit + 1) as i64);
        let mut chosen = None;
        let mut native = self
            .io
            .query(&observation(sql::Described::Everybody), vec![most.clone(), asked_about.clone()], limit + 1)
            .await
            .map_err(ReadError::into_error)?;
        if native.len() > limit {
            let (choice, queues) = self.choose_requests(focus, &asked_about, limit).await?;
            let requests = choice.requests.iter().map(|(session, request)| format!("{session}:{request},"));
            let requests = SqlParameter::Text(std::iter::once(",".to_owned()).chain(requests).collect());
            native = self
                .io
                .query(&observation(sql::Described::Chosen), vec![most, asked_about, requests], limit + 1)
                .await
                .map_err(ReadError::into_error)?;
            chosen = Some((choice, queues));
        }
        let context = self.decode_memory_context(native.first().ok_or_else(invalid_data)?, identity)?;
        if !initial.activity.same_source(&context) {
            return Err(CollectionStop::SourceChanged.error());
        }
        if native.len() > limit {
            return Err(CollectionStop::RowLimit.error());
        }
        // The list has everybody, so it knows better than the few who are described how the queues are told apart.
        let (choice, queues) = match chosen {
            Some((choice, queues)) => (Some(choice), queues),
            None => (None, queues_of(&native)?),
        };
        let (mut listed, mut records, mut grants) = (Vec::new(), Vec::new(), Vec::new());
        let mut unread = BTreeMap::new();
        for row in &native {
            if context != self.decode_memory_context(row, identity)? {
                return Err(CollectionStop::SourceChanged.error());
            }
            let (grant, columns) = decode_row(row, |row| decode(row, &context, &layout, &queues))?;
            listed.extend(grant.map(|(grant, request)| (grant, request, columns)));
        }
        // A request can get its next grant while the server makes its list, and nobody can say which of the two it has.
        let part = |(grant, request, _): &Listed| {
            let request = request.as_ref().map(|record| record.facts.key.clone());
            let alone = request.is_none().then(|| grant.identity.clone());
            grant.is_valid().then_some((request, alone))
        };
        let listed = fitting_parts(
            listed,
            part,
            |(_, request, _)| request.as_ref().map(|record| &record.facts),
            str::cmp,
            &mut self.unfit,
        )?;
        if focus.is_some() {
            self.has_every_row()?;
        }
        for (grant, request, columns) in listed {
            if unread.insert(grant.identity.clone(), columns).is_some() {
                return Err(invalid_data());
            }
            grants.push(grant);
            if let Some(request) = request {
                records.push(request);
            }
        }
        if grants.len() > limit {
            return Err(CollectionStop::RowLimit.error());
        }
        let activity = ActivityFrame { context: context.clone(), records };
        activity.validate()?;
        let complete_scope = self.unfit.is_empty()
            && initial.require_database().is_ok()
            && grants.iter().all(|row| row.request_association == RequestGrantAssociation::GenerationChecked);
        let unfit_rows = self.unfit.clone();
        Ok(MemoryFrame { context, owner: initial, scope, complete_scope, choice, activity, grants, unread, unfit_rows })
    }
    /// The list has no sort and no texts, because a statement that needs memory would wait behind those that it is about.
    async fn choose_requests(
        &mut self,
        focus: Option<&GrantLookup>,
        asked_about: &SqlParameter,
        described: usize,
    ) -> Result<(Choice, Queues)> {
        let most = listed_at_most(described) + 1;
        let rows = self
            .io
            .query(&sql::reservations(), vec![SqlParameter::Integer(most as i64), asked_about.clone()], most)
            .await
            .map_err(ReadError::into_error)?;
        // Memory that can't be read counts as none here. If the request is described, its answer names the column.
        let listed = decode_rows(&rows, &mut Vec::new(), |row| {
            let reservation = Reservation {
                request: (integer(row, "session_id")?, integer(row, "request_id")?),
                resource: None,
                granted_kibibytes: optional_count(row, "granted_memory_kb")?.map_or(0, Counter::get),
                is_next: optional_boolean(row, "is_next_candidate")? == Some(true),
            };
            Ok((place(row, "pool_id", "semaphore_id")?, reservation))
        })?;
        let queues = Queues::of(listed.iter().map(|(place, had)| (place, had.granted_kibibytes == 0)));
        let named = |(place, had): (_, _)| Reservation { resource: queues.resource(&place), ..had };
        let asked = focus.map(GrantLookup::asked_requests).transpose()?.unwrap_or_default();
        Ok((Choice::of(&asked, listed.into_iter().map(named).collect(), described), queues))
    }
    pub async fn enrich_memory(&mut self, frame: &mut MemoryFrame) -> Result<ActivityDetailStatus> {
        let selected = frame.activity.keys();
        let limit = self.options.budget.max_sql_bytes.min(16 * 1024);
        self.enrich(&mut frame.activity, &selected, limit).await
    }
    pub async fn verify_memory_context(
        &mut self,
        initial: &crate::local_source::Context,
        scope: &CensusScope,
    ) -> Result<NativeReadContext> {
        let (current, native_context) = crate::local_source::read_again(
            &mut self.io,
            &self.host,
            self.port,
            initial,
            crate::local_source::Detail::Activity,
        )
        .await?;
        if !current.database_wide {
            return Err(ActivityContext::visibility_error(&native_context, &current.activity)?);
        }
        scope.native_context(initial, &current)
    }
    fn decode_memory_context(&self, row: &NativeRow, identity: IdentityDetail) -> Result<ActivityContext> {
        if !NATIVE_EDITIONS.contains(&integer(row, "edition")?) {
            return Err(culprit_model::Error::new(
                culprit_model::ErrorCode::Unsupported,
                culprit_model::t!("collection.unsupported"),
            ));
        }
        ActivityContext::decode(row, &self.host, self.port, identity)
    }
}

fn native_time(row: &NativeRow, name: &str) -> Result<Option<String>> {
    optional_text(row, name)?.map(|value| crate::sql_time::native_time(&value)).transpose()
}
fn raw_handle(row: &NativeRow, name: &str) -> Result<Option<String>> {
    let Some(value) = optional_text(row, name)? else { return Ok(None) };
    if value.len() > 128 || !value.len().is_multiple_of(2) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid_data());
    }
    Ok(Some(value))
}
fn handle(row: &NativeRow, name: &str) -> Result<Option<String>> {
    Ok(raw_handle(row, name)?.filter(|value| !value.is_empty() && !value.bytes().all(|byte| byte == b'0')))
}
/// Whether the request and the session of a row are those that the grant belongs to. The server reads the three one after
/// the other, so the request can end in between, and somebody else can get its number.
fn association(row: &NativeRow, session: &str, request: &str, requested: &str) -> Result<RequestGrantAssociation> {
    let session_id = optional_counter(row, "session_id")?;
    let request_id = optional_counter(row, "request_id")?;
    if session_id.is_none() || request_id.is_none() {
        return Ok(RequestGrantAssociation::MissingRequest);
    }
    if session_id.as_deref() != Some(session) || request_id.as_deref() != Some(request) {
        return Ok(RequestGrantAssociation::ChangedRequest);
    }
    let (Some(login), Some(start), Some(grant_sql), Some(grant_plan), Some(request_sql), Some(request_plan)) = (
        native_time(row, "session_generation")?,
        native_time(row, "request_generation")?,
        handle(row, "grant_sql_handle")?,
        handle(row, "grant_plan_handle")?,
        handle(row, "sql_handle")?,
        handle(row, "request_plan_handle")?,
    ) else {
        return Ok(RequestGrantAssociation::InsufficientEvidence);
    };
    let parse = |value: &str| culprit_model::time::parse_local_time(value).ok_or_else(invalid_data);
    let login = parse(&login)?;
    let start = parse(&start)?;
    let requested = parse(requested)?;
    let observed = parse(&native_time(row, "grant_observed_without_offset")?.ok_or_else(invalid_data)?)?;
    if requested > observed || !works_there(super::roster::Presence::in_row(row)?.scope) {
        return Ok(RequestGrantAssociation::InsufficientEvidence);
    }
    // The request asked for its memory before Culprit began to read, and still ran then. So whoever has its number now and
    // is somebody else signed in or began later than that. The time at which it asked doesn't tell them apart: SQL Server
    // writes the login time with a delay, also when a connection pool hands the session out again, and a request can seem
    // to have asked a moment before it began.
    if login >= observed
        || start >= observed
        || !grant_sql.eq_ignore_ascii_case(&request_sql)
        || !grant_plan.eq_ignore_ascii_case(&request_plan)
    {
        return Ok(RequestGrantAssociation::ChangedRequest);
    }
    Ok(RequestGrantAssociation::GenerationChecked)
}

/// What one row says about the queue of its query. Azure SQL Database hides the pool, but not the group of the request.
fn place(row: &NativeRow, pool: &str, semaphore: &str) -> Result<QueuePlace, RowError> {
    let group = optional_counter(row, "request_group_id")?;
    Ok(QueuePlace::new(optional_counter(row, pool)?, group, optional_counter(row, semaphore)?))
}

/// From the rows themselves, if they are all that is known.
fn queues_of(rows: &[NativeRow]) -> Result<Queues> {
    let seen = decode_rows(rows, &mut Vec::new(), |row| {
        // The one row of an answer without any query says only which server answered.
        let is_query = optional_counter(row, "grant_session_id")?.is_some();
        let query = || {
            let granted = optional_count(row, "grant_granted_memory_kb")?.map_or(0, Counter::get);
            Ok((place(row, "grant_pool_id", "grant_semaphore_id")?, granted == 0))
        };
        is_query.then(query).transpose()
    })?;
    Ok(Queues::of(seen.iter().flatten().map(|(place, waits)| (place, *waits))))
}

fn decode(
    row: &NativeRow,
    context: &ActivityContext,
    layout: &fields::Layout,
    queues: &Queues,
) -> Result<Option<(NativeExecutionGrant, Option<ActivityRecord>)>, RowError> {
    let Some(session) = optional_counter(row, "grant_session_id")? else { return Ok(None) };
    if session == "0" {
        return Err(invalid_data().into());
    }
    let request_id = integer(row, "grant_request_id")?.to_string();
    let requested = native_time(row, "grant_requested_without_offset")?.ok_or_else(invalid_data)?;
    let granted = native_time(row, "grant_granted_without_offset")?;
    let request_association = association(row, &session, &request_id, &requested)?;
    let request = if request_association == RequestGrantAssociation::GenerationChecked {
        Some(rows::record(row)?.ok_or_else(invalid_data)?)
    } else {
        None
    };
    let resource = queues.resource(&place(row, "grant_pool_id", "grant_semaphore_id")?);
    let mut grant = NativeExecutionGrant {
        source: crate::sources::CURRENT_REQUEST_MEMORY.name.into(),
        identity: NativeIdentity::new(format!("{session}:{request_id}"))
            .qualified("requested_without_offset", &requested)
            .qualified("native_object", "sys.dm_exec_query_memory_grants"),
        observed_at: context.at.clone(),
        state: if granted.is_some() { ExecutionGrantState::Granted } else { ExecutionGrantState::Waiting },
        request_association,
        statement_relationship: GrantStatementRelationship::Unresolved,
        request: request.as_ref().map(|record| record.facts.clone()),
        scope: request.as_ref().map(|record| measured_in(record.facts.scope)),
        requested_without_offset: requested,
        granted_without_offset: granted,
        requested_kibibytes: None,
        required_kibibytes: None,
        granted_kibibytes: None,
        used_kibibytes: None,
        maximum_used_kibibytes: None,
        ideal_kibibytes: None,
        wait_ms: None,
        timeout_seconds: None,
        degree_of_parallelism: None,
        reserved_workers: None,
        used_workers: None,
        maximum_used_workers: None,
        resource,
        resource_observation: None,
        workload_group: optional_counter(row, "grant_group_id")?
            .map(|group| NativeIdentity::new(group).qualified("kind", "sql-server-resource-governor-group")),
        workload_group_tempdb: None,
        queue: ExecutionGrantQueue::default(),
        native_properties: Default::default(),
        available_columns: vec!["session_id".into(), "request_id".into(), "request_time".into()],
        native_null_columns: vec![],
    };
    layout.decode(row, &mut grant)?;
    for (name, alias) in
        [("pool_id", "grant_pool_id"), ("group_id", "grant_group_id"), ("resource_semaphore_id", "grant_semaphore_id")]
    {
        if let Some(value) = optional_counter(row, alias)? {
            grant.native_properties.insert(name.into(), value.into());
        }
    }
    for (name, alias) in [("sql_handle", "grant_sql_handle"), ("plan_handle", "grant_plan_handle")] {
        if let Some(value) = raw_handle(row, alias)? {
            let handle = Handle::from(format!("0x{}", value.to_ascii_uppercase()));
            grant.native_properties.insert(name.into(), handle.into());
        }
    }
    Ok(Some((grant, request)))
}

#[cfg(test)]
mod tests;
