//! Explicit, bounded enrichment of pages the shared activity reader already observed. Request/coordinator waits
//! and native task waits identify sampled affected participants, never a transient latch holder, allocator or a
//! complete parallel-task population. The exact focused route checks its original coordinator only.
//! Header calls can perform I/O/latching, so this profile is opt-in and still requires native cost qualification.
//! https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-db-page-info-transact-sql
pub mod context;
mod declared;
pub mod fields;
pub mod file_epoch;
pub mod focus;
pub mod holders;
pub mod index_context;
mod page_alone;

pub mod participants;
pub mod rows;

pub mod shared_tempdb;
pub mod sql;
pub use declared::{
    FocusedPageWait, FocusedSharedTempdbPageWait, PageWaitTargets, PageWaitTasks, SharedTempdbPageWaitTargets,
};
pub use sql::focused_observation;
use sql::{PagesOf, TaskRows};
pub mod task_waits;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod writers;

use super::census_scope::CensusScope;
use super::participants::Check;
use super::{ActivityContext, ActivityFrame, ActivityReader, ActivityRecord};
use crate::activity::reads::visibility::refused;
use crate::row::invalid_data;
use crate::session::{ReadError, SqlServerSession, stops_remaining_reads};
use crate::sql_parameter::SqlParameter;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::time::canonical_time;
use culprit_model::wait_resources::{ObservedWaitResource, WaitResourceKind};
use culprit_model::{
    ActivityScopeBasis, Error, ErrorCode, NativeIdentity, Result, SharedResourceIdentity, request_code::NameLookup, t,
};

use crate::request_work::page_waits::capture::{ActivityPageRoster, ActivityRequestSelector};
use crate::request_work::page_waits::holders::{
    MAX_PAGE_TASK_HOLDER_ROWS, MssqlPageTaskIdentity, PageTaskHolderRelation, PageTaskHolderTargetCheck,
};
use crate::request_work::page_waits::writers::{MssqlPageWritePlanProof, PageWriterTargetState};
use crate::request_work::page_waits::{
    MAX_PAGE_WAIT_OBSERVATIONS, MappedPageIdentity, MappedPageTarget, MssqlPageTaskWait, PageHeaderFacts,
    PageIndexOperations, PageReadOnce, PageScopeAdmission, PageTargetScope, PageWaitAddress, PageWaitObject,
    PageWaitRecheck, PageWaitRelation, PageWaitRequestState, PageWaitResolution, PageWaitTargetKind, UnreadTasks,
    classify_sql_server_page_header,
};
use crate::request_work::page_waits::{NativePageWait, NativePageWaitSnapshot};
use culprit_model::coverage::{UnfitRows, UnreadCount};
use culprit_mssql_portable::reports::page_writers::PageWriterRelation;
use culprit_protocol::activity::ActivityDetailStatus;
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionTarget, NativeReadContext, SourcePartition};
use rows::{HeaderRecord, PageAddress};
use std::{
    collections::{BTreeMap, BTreeSet},
    pin::Pin,
};

pub(crate) const MAX_PAGES: usize = 8;
const MAX_SQL_BYTES: u32 = 16 * 1024;

pub struct PageWaitCapture {
    pub context: ActivityContext,
    pub snapshot: NativePageWaitSnapshot,
    pub limited: bool,
    /// Numbers that the requests of these observations lack.
    pub unread_counts: Vec<UnreadCount>,
    /// The rows of the lists that were left out because they can't be true.
    pub unfit_rows: Vec<UnfitRows>,
    pub guard: PageWaitGuard,
}
pub struct PageWaitGuard(context::LookupContext);

#[cfg(any(test, feature = "native-test-support"))]
impl PageWaitGuard {
    pub fn from_fixture(initial: context::LookupContext) -> Self {
        Self(initial)
    }
}
impl PageWaitCapture {
    pub fn into_population(
        self,
        focus: Option<crate::request_work::page_waits::capture::PageWaitFocusCheck>,
    ) -> Result<(crate::request_work::page_waits::capture::PagePopulationRead, PageWaitGuard)> {
        let context = NativeReadContext {
            target: self.collection_target(),
            partition: self.source_partition()?,
            database_writable: self.database_writable(),
            observed_from: self.snapshot.observed_from.clone(),
            observed_until: self.snapshot.observed_until.clone(),
        };
        let unread_tasks = self.unread_tasks();
        let read = crate::request_work::page_waits::capture::PagePopulationRead {
            context,
            snapshot: self.snapshot,
            limited: self.limited,
            unread_counts: self.unread_counts,
            unfit_rows: self.unfit_rows,
            unread_tasks,
            long_waits_failure: self.guard.0.long_waits_failure.clone(),
            focus,
        };
        Ok((read, self.guard))
    }
    pub fn collection_target(&self) -> CollectionTarget {
        match self.guard.0.server() {
            Some(server) => CollectionTarget::Shared(server.identity.clone()),
            None => self.context.database.clone().into(),
        }
    }
    pub fn source_partition(&self) -> Result<SourcePartition> {
        match self.guard.0.server() {
            Some(server) => server.partition(),
            None => self.guard.0.authority.source_partition(),
        }
    }
    /// The connected application's updateability is not the role of an independently scoped shared tempdb.
    pub fn database_writable(&self) -> Option<bool> {
        self.collection_target().database().and(self.context.writable)
    }
    pub fn unread_tasks(&self) -> Option<UnreadTasks> {
        self.guard.0.unread_tasks
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LookupAdmission {
    ObservedPopulation,
    OriginalFocus,
}

struct Candidate {
    record: usize,
    resource: ObservedWaitResource,
    address: Option<PageAddress>,
    state: LookupState,
    before_check: Option<PageWaitRecheck>,
    after_check: Option<PageWaitRecheck>,
    statement_identity: Option<NativeIdentity>,
    plan_identity: Option<NativeIdentity>,
    index_operations: Option<PageIndexOperations>,
    unread_counters: Vec<String>,
    task_wait: Option<MssqlPageTaskWait>,
}
enum LookupState {
    Pending,
    /// A page of any database, for a question about a server, or a page of tempdb. Nobody can say of which incarnation of
    /// the database it is, so it's read once.
    Elsewhere,
    Unresolved(PageWaitResolution),
    /// Without anything read if the number of the page says what it is.
    Once(Option<Box<PageReadOnce>>),
    Observed {
        target: Box<MappedPageTarget>,
        file_epoch: Box<file_epoch::FileEpoch>,
    },
}
impl Candidate {
    fn is_pending(&self) -> bool {
        matches!(self.state, LookupState::Pending)
    }
    fn is_elsewhere(&self) -> bool {
        matches!(self.state, LookupState::Elsewhere)
    }
    /// Whether its request is still worth a look.
    fn is_open(&self) -> bool {
        matches!(self.state, LookupState::Pending | LookupState::Elsewhere | LookupState::Once(_))
    }
    fn withhold(&mut self, resolution: PageWaitResolution) {
        if resolution == PageWaitResolution::UnverifiedSource {
            self.statement_identity = None;
            self.plan_identity = None;
        }
        self.state = LookupState::Unresolved(resolution);
    }
}

impl Candidate {
    /// Its request ran the same statement at both looks, and its task waited for the page at both.
    fn confirm_statement(&mut self, record: &ActivityRecord, before: &Check, after: &Check) {
        let checks = [&self.before_check, &self.after_check];
        let always = |is: fn(&PageWaitRecheck) -> bool| checks.into_iter().all(|check| check.as_ref().is_some_and(is));
        if always(|check| check.request == PageWaitRequestState::SameStatement)
            && matches!(record.current_sql, super::NativeStatement::Available(_))
            && (self.task_wait.is_none() || always(|check| check.wait == PageWaitRelation::OriginalObserved))
            && let Some((statement, plan)) = after.identities(before)
        {
            self.statement_identity = Some(statement);
            self.plan_identity = plan;
        }
    }
}

impl<R: SqlServerSession> ActivityReader<R> {
    /// The caller owns confirmed close and stages the returned data until that close succeeds.
    pub async fn capture_page_wait_targets(&mut self) -> Result<PageWaitCapture> {
        self.capture_page_population(false, None, TaskRows::Documented).await
    }

    pub async fn capture_scan_page_wait_targets(&mut self, include_shared: bool) -> Result<PageWaitCapture> {
        self.capture_page_population(include_shared, None, TaskRows::Asked).await
    }

    pub async fn capture_paired_page_wait_targets(
        &mut self,
        original: &NativeReadContext,
        requests: &[ActivityRequestSelector],
    ) -> Result<PageWaitCapture> {
        if !ActivityRequestSelector::is_canonical(requests)
            || !original.has_qualified_local_owner()
            || original.missing_part().is_some()
        {
            return Err(invalid_data());
        }
        self.capture_page_population(false, Some((original, requests)), TaskRows::Asked).await
    }

    async fn capture_page_population(
        &mut self,
        include_shared: bool,
        original: Option<(&NativeReadContext, &[ActivityRequestSelector])>,
        wanted: TaskRows,
    ) -> Result<PageWaitCapture> {
        let server = original.and_then(|(original, _)| original.target.shared());
        let initial = match server {
            Some(server) => {
                self.select_census_scope(CensusScope::Instance(Box::new(server.clone())));
                context::initial_of_a_server(self, server).await?
            }
            None => context::initial_scan(self, include_shared).await?,
        };
        if let Some((original, _)) = original {
            initial.authority.require_run()?;
            let current = self.census_scope.native_context(&initial.authority, &initial.authority)?;
            if current.missing_part().is_some() {
                return Err(CollectionStop::SourceUnavailable.error());
            }
            if !current.matches_earlier_scope(original) {
                return Err(CollectionStop::SourceChanged.error());
            }
        }
        let mut population = self.page_population(wanted, original.map(|(_, requests)| requests)).await?;
        if !initial.matches_initial(&population.frame) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let admission = if let Some((_, requests)) = original {
            population.retain_requests(requests, server.is_none().then_some(initial.authority.database_id));
            // The existing participant/wait recheck still precedes deep work. Original Activity need not
            // have had this wait; this guards the currently selected point without borrowing old wait facts.
            LookupAdmission::OriginalFocus
        } else {
            LookupAdmission::ObservedPopulation
        };
        self.capture_selected_page_wait_targets(population, initial, admission).await
    }

    /// Caller admission must independently own this actual shared resource. The reader verifies that native
    /// resource on its existing connection; a configured route/name never grants shared-target authority.
    pub async fn capture_shared_tempdb_page_wait_targets(
        &mut self,
        resource: &SharedResourceIdentity,
    ) -> Result<PageWaitCapture> {
        self.select_census_scope(CensusScope::Instance(Box::new(resource.clone())));
        let initial = context::initial_shared(self, resource).await?;
        let population = self.page_population(TaskRows::Documented, None).await?;
        if !initial.matches_initial(&population.frame) {
            return Err(CollectionStop::SourceChanged.error());
        }
        self.capture_selected_page_wait_targets(population, initial, LookupAdmission::ObservedPopulation).await
    }

    async fn capture_selected_page_wait_targets(
        &mut self,
        population: task_waits::Population,
        mut initial: context::LookupContext,
        admission: LookupAdmission,
    ) -> Result<PageWaitCapture> {
        let task_waits::Population { mut frame, tasks, limited, unread, refusal, long_waits_failure } = population;
        (initial.unread_tasks, initial.long_waits_failure) = (unread, long_waits_failure);
        let (mut candidates, selection_limited) = select(&frame, &tasks, &initial, admission);
        let limited = limited || selection_limited;
        let keys = candidates.iter().map(|candidate| frame.records[candidate.record].facts.key.clone()).collect();
        if candidates.is_empty() {
            // Without the right nobody can tell a request without waiting tasks from tasks that the login can't see.
            if admission == LookupAdmission::OriginalFocus && initial.unread_tasks == Some(UnreadTasks::RightMissing) {
                let hidden = || Error::new(ErrorCode::PermissionDenied, t!("provider.mssql.page_tasks.visibility"));
                return Err(refused(refusal.unwrap_or_else(hidden)));
            }
            return self.finish_page_capture(frame, candidates, limited, initial).await;
        }
        for candidate in &mut candidates {
            let unavailable = match candidate.state {
                LookupState::Pending => candidate.address.and_then(|address| initial.unavailable_for(address)),
                LookupState::Elsewhere => initial.unavailable_elsewhere(),
                _ => None,
            };
            if let Some(unavailable) = unavailable {
                candidate.withhold(unavailable);
            }
        }
        if !candidates.iter().any(Candidate::is_open) {
            if admission == LookupAdmission::ObservedPopulation {
                self.enrich_page_participants(&mut frame, &keys).await?;
            }
            return self.finish_page_capture(frame, candidates, limited, initial).await;
        }

        let indices = open_indices(&candidates);
        let before = match self.page_participants(&frame, &indices, &candidates).await {
            Ok(rows) => rows,
            Err(error) if stops_remaining_reads(&error) => return Err(error),
            Err(error) => {
                withhold_open(&mut candidates, error_resolution(error.code));
                return self.finish_page_capture(frame, candidates, limited, initial).await;
            }
        };
        apply_request_checks(&frame, &mut candidates, &before);
        if admission == LookupAdmission::OriginalFocus {
            for candidate in &mut candidates {
                if candidate.is_open()
                    && !candidate.before_check.as_ref().is_some_and(|check| {
                        check.request == PageWaitRequestState::SameStatement
                            && check.wait == PageWaitRelation::OriginalObserved
                    })
                {
                    candidate.withhold(PageWaitResolution::Unavailable);
                }
            }
        }
        if !candidates.iter().any(Candidate::is_open) {
            if admission == LookupAdmission::ObservedPopulation {
                self.enrich_page_participants(&mut frame, &keys).await?;
            }
            return self.finish_page_capture(frame, candidates, limited, initial).await;
        }
        self.admit_page_headers(&initial).await?;
        self.read_pages_elsewhere(&mut candidates, &frame.context.at, &initial).await?;
        let addresses = admitted_addresses(&candidates);
        let headers_before = match self.page_headers(&addresses, &initial).await {
            Ok(rows) => rows,
            Err(error) if stops_remaining_reads(&error) => return Err(error),
            Err(error) => {
                withhold_open(&mut candidates, error_resolution(error.code));
                self.enrich_page_participants(&mut frame, &keys).await?;
                return self.finish_page_capture(frame, candidates, limited, initial).await;
            }
        };
        self.enrich_page_participants(&mut frame, &keys).await?;
        // The existing index function/catalog route is application-database scoped. A shared page does not
        // authorize that call against tempdb; its missing targeted index attribution remains explicit.
        let index_read = if initial.shared_only {
            index_context::ReadPlan::Empty
        } else {
            index_context::ReadPlan::prepare(&mut self.io, &initial, &headers_before).await?
        };
        self.admit_page_headers(&initial).await?;
        let index_points = index_read.acquire(&mut self.io).await?;
        for candidate in &mut candidates {
            if let Some(point) = candidate.address.and_then(|address| index_points.get(&address).cloned()) {
                (candidate.index_operations, candidate.unread_counters) = (Some(point.operations), point.unread);
            }
            if candidate.address.is_some_and(|address| initial.shared_for(address).is_some()) && candidate.is_pending()
            {
                candidate.index_operations = Some(PageIndexOperations::Unavailable);
            }
        }
        let headers_after = match self.page_headers(&addresses, &initial).await {
            Ok(rows) => rows,
            Err(error) if stops_remaining_reads(&error) => return Err(error),
            Err(error) => {
                withhold_open(&mut candidates, error_resolution(error.code));
                return self.finish_page_capture(frame, candidates, limited, initial).await;
            }
        };
        let after = match self.page_participants(&frame, &indices, &candidates).await {
            Ok(rows) => rows,
            Err(error) if stops_remaining_reads(&error) => return Err(error),
            Err(error) => {
                withhold_open(&mut candidates, error_resolution(error.code));
                return self.finish_page_capture(frame, candidates, limited, initial).await;
            }
        };
        let final_context = context::read(self, &initial).await?;
        if !initial.same_source(&final_context) {
            return Err(CollectionStop::SourceChanged.error());
        }
        initial.shared = final_context.shared.clone();
        for candidate in &mut candidates {
            if !candidate.is_open() {
                continue;
            }
            let record = &frame.records[candidate.record];
            let checked = after.get(&candidate.record).ok_or_else(invalid_data)?;
            candidate.after_check = Some(checked.recheck(record, &candidate.resource, candidate.task_wait.as_ref()));
            let original = before.get(&candidate.record).ok_or_else(invalid_data)?;
            candidate.confirm_statement(record, &original.request, &checked.request);
            if let LookupState::Once(read) = &candidate.state {
                let read_at = read.as_ref().map_or(&original.request.at, |read| &read.observed_at);
                let until = &final_context.authority.activity.at;
                let moments = [&frame.context.at, &original.request.at, read_at, &checked.request.at, until];
                if !chronological(&moments.map(String::as_str)) {
                    return Err(CollectionStop::SourceChanged.error());
                }
                continue;
            }
            let address = candidate.address.ok_or_else(invalid_data)?;
            let header_before = headers_before.get(&address).ok_or_else(invalid_data)?;
            let header_after = headers_after.get(&address).ok_or_else(invalid_data)?;
            if let Some(point) = &mut candidate.index_operations {
                if let PageIndexOperations::Observed { observed_at, .. } = point
                    && !chronological(&[&header_before.observed_at, observed_at, &header_after.observed_at])
                {
                    return Err(CollectionStop::SourceChanged.error());
                }
                index_context::qualify(point, None, header_before, header_after);
            }
            if !chronological(&[
                &initial.authority.activity.at,
                &frame.context.at,
                &original.request.at,
                &header_before.observed_at,
                &header_after.observed_at,
                &checked.request.at,
                &final_context.authority.activity.at,
            ]) {
                return Err(CollectionStop::SourceChanged.error());
            }
            if !address.matches(&header_before.header)? || !address.matches(&header_after.header)? {
                candidate.withhold(PageWaitResolution::Unavailable);
                continue;
            }
            if header_before.file_epoch.is_none() || header_after.file_epoch.is_none() {
                candidate.withhold(PageWaitResolution::UnverifiedSource);
                continue;
            }
            if !header_before.same_mapping(header_after) {
                candidate.withhold(PageWaitResolution::ChangedMetadata);
                continue;
            }
            match mapped_target(&initial, header_after) {
                Ok(target) => {
                    if let Some(point) = &mut candidate.index_operations {
                        index_context::qualify(point, Some(&target), header_before, header_after);
                    }
                    candidate.state = LookupState::Observed {
                        target: Box::new(target),
                        file_epoch: Box::new(header_after.file_epoch.clone().ok_or_else(invalid_data)?),
                    };
                }
                Err(_) => candidate.withhold(PageWaitResolution::UnverifiedSource),
            }
        }
        let captured = finish(frame, candidates, limited, initial, final_context.observed_until().to_owned())?;
        Ok(PageWaitCapture { unfit_rows: self.unfit.clone(), ..captured })
    }

    async fn admit_page_headers(&mut self, context: &context::LookupContext) -> Result<()> {
        if context.authority.activity.edition != crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE {
            // No equivalent Azure resource-stat contract exists for this boxed/MI route. Its small, explicit
            // header budget is not a production load qualification or permission to infer spare capacity.
            return Ok(());
        }
        crate::resources::reads::admission::admit_resources(&mut self.io).await.map_err(|error| {
            let error = error.into_error();
            let reason = match CollectionStop::from_error(&error) {
                CollectionStop::Pressure => culprit_model::message!("provider.mssql.page_wait_targets.pressure"),
                CollectionStop::PressureUnavailable => {
                    culprit_model::message!("provider.mssql.page_wait_targets.pressure_unavailable")
                }
                _ => return error,
            };
            error.with_message(reason)
        })
    }

    /// No target is admitted from an unqualified None/None identity. Unresolved native wait evidence may still
    /// be returned to the scan after close, while a collector cannot verify such a source for publication.
    pub async fn verify_page_wait_context(&mut self, guard: &PageWaitGuard) -> Result<bool> {
        let checked = context::read(self, &guard.0).await?;
        Ok(guard.0.same_source(&checked)
            && chronological(&[&guard.0.authority.activity.at, &checked.authority.activity.at]))
    }

    /// Many places end with this, so it comes in a box.
    fn finish_page_capture(
        &mut self,
        frame: ActivityFrame,
        candidates: Vec<Candidate>,
        limited: bool,
        mut initial: context::LookupContext,
    ) -> Pin<Box<impl Future<Output = Result<PageWaitCapture>>>> {
        Box::pin(async move {
            let checked = context::read(self, &initial).await?;
            if !initial.same_observed_source(&checked)
                || !chronological(&[&initial.authority.activity.at, &frame.context.at, &checked.authority.activity.at])
            {
                return Err(CollectionStop::SourceChanged.error());
            }
            let until = checked.observed_until().to_owned();
            initial.shared = checked.shared;
            let captured = finish(frame, candidates, limited, initial, until)?;
            Ok(PageWaitCapture { unfit_rows: self.unfit.clone(), ..captured })
        })
    }

    pub async fn page_headers(
        &mut self,
        addresses: &BTreeSet<PageAddress>,
        context: &context::LookupContext,
    ) -> Result<BTreeMap<PageAddress, HeaderRecord>> {
        if addresses.is_empty() {
            return Ok(BTreeMap::new());
        }
        if addresses.len() > MAX_PAGES || addresses.iter().any(|address| !context.accepts(*address)) {
            return Err(invalid_data());
        }
        let is_shared = |address: &PageAddress| context.shared_for(*address).is_some();
        let (shared, own): (Vec<_>, Vec<_>) = addresses.iter().copied().partition(is_shared);
        let (of, asked) = match (own.is_empty(), shared.is_empty()) {
            (false, false) => (PagesOf::Both, vec![&own, &shared]),
            (true, _) => (PagesOf::SharedTempdb, vec![&shared]),
            (_, true) => (PagesOf::RequestDatabase, vec![&own]),
        };
        let parameters = asked.into_iter().map(|pages| sql::pages(pages)).collect::<Result<Vec<_>>>()?;
        let rows =
            self.io.query(&sql::headers(of), parameters, addresses.len()).await.map_err(ReadError::into_error)?;
        if rows.len() != addresses.len() {
            return Err(invalid_data());
        }
        let mut headers = BTreeMap::new();
        for row in &rows {
            let mut header = HeaderRecord::decode(row)?;
            header.file_epoch = file_epoch::FileEpoch::select(context, &header);
            let asked = if is_shared(&header.address) { &shared } else { &own };
            if asked.get(header.ordinal) != Some(&header.address) || headers.insert(header.address, header).is_some() {
                return Err(invalid_data());
            }
        }
        Ok(headers)
    }
}

fn select(
    frame: &ActivityFrame,
    tasks: &[Option<MssqlPageTaskWait>],
    context: &context::LookupContext,
    admission: LookupAdmission,
) -> (Vec<Candidate>, bool) {
    let mut candidates = Vec::new();
    let mut addresses = BTreeSet::new();
    let mut limited = false;
    for (index, record) in frame.records.iter().enumerate() {
        if record.facts.key.request.is_none() {
            continue;
        }
        let task = tasks.get(index).and_then(Option::as_ref);
        let resources = match task {
            Some(task) => std::slice::from_ref(&task.resource),
            None => record.facts.wait.as_ref().map(|wait| wait.identified_resources.as_slice()).unwrap_or_default(),
        };
        for resource in resources {
            if !matches!(resource.kind, WaitResourceKind::MemoryPage | WaitResourceKind::PageIo) {
                continue;
            }
            if candidates.len() == MAX_PAGE_WAIT_OBSERVATIONS {
                limited = true;
                continue;
            }
            let address = PageAddress::parse(&resource.native.id);
            let state = match address {
                None => LookupState::Unresolved(PageWaitResolution::UnrecognizedAddress),
                Some(address) => match place_of(address, record.facts.scope, context, admission) {
                    LookupState::Unresolved(reason) => LookupState::Unresolved(reason),
                    _ if !addresses.contains(&address) && addresses.len() == MAX_PAGES => {
                        limited = true;
                        LookupState::Unresolved(PageWaitResolution::Limit)
                    }
                    open => {
                        addresses.insert(address);
                        open
                    }
                },
            };
            candidates.push(Candidate {
                record: index,
                resource: resource.clone(),
                address,
                state,
                before_check: None,
                after_check: None,
                statement_identity: None,
                plan_identity: None,
                index_operations: None,
                unread_counters: Vec::new(),
                task_wait: task.cloned(),
            });
        }
    }
    (candidates, limited)
}

/// Where the page of this request can be looked up. Everybody shares tempdb, so a page there is looked at alone. The list of
/// everybody who waits is about no other database.
fn place_of(
    address: PageAddress,
    request: ActivityScopeBasis,
    context: &context::LookupContext,
    admission: LookupAdmission,
) -> LookupState {
    match request {
        ActivityScopeBasis::RequestDatabase | ActivityScopeBasis::InstanceMember if context.accepts(address) => {
            LookupState::Pending
        }
        _ if admission == LookupAdmission::ObservedPopulation => {
            LookupState::Unresolved(PageWaitResolution::OutsideDatabase)
        }
        ActivityScopeBasis::InstanceMember => LookupState::Elsewhere,
        ActivityScopeBasis::RequestDatabase if shared_tempdb::Context::accepts(address) => LookupState::Elsewhere,
        _ => LookupState::Unresolved(PageWaitResolution::OutsideDatabase),
    }
}

fn open_indices(candidates: &[Candidate]) -> Vec<usize> {
    candidates
        .iter()
        .filter(|candidate| candidate.is_open())
        .map(|candidate| candidate.record)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}
fn admitted_addresses(candidates: &[Candidate]) -> BTreeSet<PageAddress> {
    candidates.iter().filter(|candidate| candidate.is_pending()).filter_map(|candidate| candidate.address).collect()
}
fn apply_request_checks(
    frame: &ActivityFrame,
    candidates: &mut [Candidate],
    checks: &BTreeMap<usize, participants::CheckedParticipant>,
) {
    for candidate in candidates.iter_mut().filter(|candidate| candidate.is_open()) {
        candidate.before_check = checks.get(&candidate.record).map(|checked| {
            checked.recheck(&frame.records[candidate.record], &candidate.resource, candidate.task_wait.as_ref())
        });
    }
}
/// What was read of a page elsewhere stays, because nothing else has to confirm it.
fn withhold_open(candidates: &mut [Candidate], resolution: PageWaitResolution) {
    for candidate in candidates {
        if matches!(candidate.state, LookupState::Pending | LookupState::Elsewhere) {
            candidate.withhold(resolution);
        }
    }
}
fn error_resolution(code: ErrorCode) -> PageWaitResolution {
    match code {
        ErrorCode::PermissionDenied => PageWaitResolution::PermissionDenied,
        ErrorCode::Unsupported => PageWaitResolution::Unsupported,
        _ => PageWaitResolution::Unavailable,
    }
}

fn finish(
    frame: ActivityFrame,
    candidates: Vec<Candidate>,
    limited: bool,
    mut guard: context::LookupContext,
    until: String,
) -> Result<PageWaitCapture> {
    let context = guard.capture_context()?;
    let mut unread = BTreeMap::<usize, Vec<&String>>::new();
    for candidate in &candidates {
        let of_request = frame.records.get(candidate.record).into_iter().flat_map(|row| &row.unread);
        unread.entry(candidate.record).or_default().extend(of_request.chain(&candidate.unread_counters));
    }
    let unread_counts = crate::row::unread_counts(unread.into_values());
    let records: BTreeMap<_, _> =
        frame.records.into_iter().enumerate().map(|(index, row)| (index, row.into_redacted_point())).collect();
    if let Some(shared) = &mut guard.shared {
        for candidate in &candidates {
            if let LookupState::Observed { target, file_epoch } = &candidate.state
                && matches!(target.scope, PageTargetScope::SharedResource { .. })
            {
                shared.retain_file(file_epoch)?;
            }
        }
    }
    let observations = candidates
        .into_iter()
        .map(|candidate| {
            let (resolution, target, read_once) = match candidate.state {
                LookupState::Pending | LookupState::Elsewhere => (PageWaitResolution::Unavailable, None, None),
                LookupState::Unresolved(resolution) => (resolution, None, None),
                LookupState::Once(read) => (PageWaitResolution::ReadOnce, None, read.map(|read| *read)),
                LookupState::Observed { target, .. } => (PageWaitResolution::ObservedAtBothBounds, Some(target), None),
            };
            let mut request = records.get(&candidate.record).ok_or_else(invalid_data)?.clone();
            if candidate.task_wait.is_some()
                && candidate.statement_identity.is_none()
                && request.statement.is_available()
            {
                request.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
                request.statement_maintenance = None;
            }
            Ok(NativePageWait {
                source: crate::sources::PAGE_WAIT_TARGETS.name.into(),
                // A task can come from the second list, which is later than the first one.
                observed_from: candidate.task_wait.as_ref().map_or(&frame.context.at, |task| &task.observed_at).clone(),
                observed_until: until.clone(),
                request,
                task_wait: candidate.task_wait,
                before_check: candidate.before_check,
                after_check: candidate.after_check,
                resource: candidate.resource,
                observed_address: candidate.address.map(|address| PageWaitAddress {
                    database_id: address.database,
                    file_id: address.file,
                    page_id: address.page,
                }),
                resolution,
                target,
                statement_identity: candidate.statement_identity,
                plan_identity: candidate.plan_identity,
                index_operations: candidate.index_operations,
                read_once,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let snapshot = NativePageWaitSnapshot {
        source: crate::sources::PAGE_WAIT_TARGETS.name.into(),
        observed_from: context.at.clone(),
        observed_until: until,
        observations,
    };
    if !snapshot.is_valid() {
        return Err(invalid_data());
    }
    let (unfit_rows, guard) = (Vec::new(), PageWaitGuard(guard));
    Ok(PageWaitCapture { context, snapshot, limited, unread_counts, unfit_rows, guard })
}

pub fn chronological(instants: &[&str]) -> bool {
    let moments: Result<Vec<_>> = instants.iter().map(|at| culprit_model::parse_utc_instant(at)).collect();
    moments.is_ok_and(|moments| moments.is_sorted())
}

pub fn mapped_target(context: &context::LookupContext, record: &HeaderRecord) -> Result<MappedPageTarget> {
    let (_, database) = context.database_identity(record.address)?;
    let epoch = file_epoch::FileEpoch::select(context, record).ok_or_else(invalid_data)?;
    let facts = header_facts(record)?;
    let object = object(record);
    let scope = match context.shared_for(record.address) {
        Some(shared) => PageTargetScope::SharedResource { context: Box::new(shared.read_context()?) },
        None => PageTargetScope::RequestDatabase,
    };
    let (database, file) = scope.bind_identities(database, epoch.identity())?;
    let target = MappedPageTarget {
        scope,
        identity_basis: epoch.basis(),
        database,
        file,
        kind: target_kind(&facts, record.catalog.index_type),
        header: facts,
        object,
        object_lookup: object_lookup(record),
    };
    if target.is_valid() { Ok(target) } else { Err(invalid_data()) }
}
fn header_facts(record: &HeaderRecord) -> Result<PageHeaderFacts> {
    let header = &record.header;
    Ok(PageHeaderFacts {
        database_id: record.address.database,
        file_id: record.address.file,
        page_id: record.address.page,
        header_version: nonnegative(header.header_version)?,
        page_type: nonnegative(header.page_type)?,
        level: nonnegative(header.level)?,
        object_id: header.object_id.map(|id| id.to_string()),
        index_id: header.index_id.map(|id| id.to_string()),
        partition_id: header.partition_id.clone(),
        allocation_unit_id: header.allocation_unit_id.clone(),
        lsn: header.lsn.clone(),
        next_file_id: nonnegative(header.next_file_id)?,
        next_page_id: nonnegative(header.next_page_id)?,
    })
}
fn nonnegative(value: Option<i32>) -> Result<Option<u32>> {
    value.map(crate::row::narrow::<u32>).transpose()
}
fn object(record: &HeaderRecord) -> Option<PageWaitObject> {
    let catalog = &record.catalog;
    let header = &record.header;
    let id = catalog.object_id?;
    if header.object_id != Some(id)
        || header.index_id != catalog.index_id
        || header.partition_id != catalog.partition_id
    {
        return None;
    }
    let native = crate::catalog::reads::index_operations::targeted::object_identity(
        id.try_into().ok()?,
        catalog.index_id.map(u32::try_from).transpose().ok()?,
        catalog.index_type.map(i64::from),
        catalog.object_created.as_deref(),
        catalog.object_modified.as_deref(),
        catalog.hobt_id.as_deref(),
    )?;
    Some(PageWaitObject {
        native,
        schema: catalog.schema_name.clone()?,
        name: catalog.object_name.clone()?,
        index_name: catalog.index_name.clone(),
    })
}
/// How to find the name of an object that the catalog hides from the login.
fn object_lookup(record: &HeaderRecord) -> Option<NameLookup> {
    nameless_object(record).map(|id| crate::request_work::object_lookup(id, record.address.database))
}

/// The number of the object that a page belongs to, if the catalog has no row for it.
fn nameless_object(record: &HeaderRecord) -> Option<i32> {
    /// The pages that map the free space of a file carry this number, and no object has it.
    const ALLOCATION: i32 = 99;
    record.header.object_id.filter(|&id| id != 0 && id != ALLOCATION && record.catalog.object_id.is_none())
}
fn target_kind(header: &PageHeaderFacts, index_type: Option<i32>) -> PageWaitTargetKind {
    // Native format meanings, not an elapsed/cause verdict. Allocation maps retain their separate mechanisms;
    // neither an observed allocation page nor a rowstore leaf identifies an allocating statement or latch holder.
    // Rowstore leaf/branch labels also require sys.indexes' native clustered/nonclustered rowstore type, rather
    // than interpreting a columnstore or invisible index's page layout from its numeric index ID alone.
    // https://ptgmedia.pearsoncmg.com/images/9780735658561/samplepages/9780735658561.pdf
    // https://techcommunity.microsoft.com/blog/sqlserver/how-to-use-dbcc-page/383094
    // https://learn.microsoft.com/sql/relational-databases/system-catalog-views/sys-indexes-transact-sql
    match classify_sql_server_page_header(header) {
        PageWaitTargetKind::IndexLeaf | PageWaitTargetKind::IndexBranch if !matches!(index_type, Some(1 | 2)) => {
            PageWaitTargetKind::Unclassified
        }
        kind => kind,
    }
}

#[cfg(test)]
mod tests;
