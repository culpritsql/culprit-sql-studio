//! Mapping an observed wait target identifies current metadata and affected participants. It does not establish
//! continuous page identity, an allocation's origin or the request that owns a transient latch.
pub mod budget;
pub mod busy_page;
use super::{participant::RequestObservation, works_there};
use crate::catalog::index_operations::MssqlIndexOperations;
use crate::reads::ReadRow;
use culprit_model::{
    ActivityKey, ActivityScopeBasis, Counter, NativeIdentity, Result, SharedResourceKind,
    dialect::GrammarProfile,
    identity::valid_activity_label as identifier,
    ids::valid_evidence_key as valid_key,
    plan::digest,
    time::{ObservationBounds, canonical_time, valid_local_time},
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::{CollectionStop, CollectionTarget, NativeReadContext, SourcePartition, activity::RequestWork};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

pub mod capture;
pub mod focus;
pub mod holders;
mod read_once;
pub mod report;
mod resource;
mod shared;
mod tasks;
pub mod writers;
pub use read_once::PageReadOnce;
pub use resource::{same_sql_server_page, space_page};
pub use shared::shared_thing;
pub use tasks::{MssqlPageTaskWait, UnreadTasks};

pub trait PageWaitRequest: RequestObservation {
    fn is_idle(&self) -> bool;
    fn native_wait_type(&self) -> Option<&str>;
    fn native_wait_elapsed_ms(&self) -> Option<Counter>;
    fn observed_wait_resources(&self) -> &[ObservedWaitResource];
    fn was_between_statements(&self) -> bool;
}

impl<N: culprit_protocol::activity::NativeSessionDetails, L: culprit_protocol::activity::ActivityLock> PageWaitRequest
    for culprit_protocol::activity::RequestPoint<N, L>
{
    fn is_idle(&self) -> bool {
        self.idle
    }
    fn native_wait_type(&self) -> Option<&str> {
        self.wait.as_ref().and_then(|wait| wait.native_type.as_deref())
    }
    fn native_wait_elapsed_ms(&self) -> Option<Counter> {
        self.wait.as_ref().and_then(|wait| wait.elapsed_ms)
    }
    fn observed_wait_resources(&self) -> &[ObservedWaitResource] {
        self.wait.as_ref().map_or(&[], |wait| wait.identified_resources.as_slice())
    }
    fn was_between_statements(&self) -> bool {
        self.key.request.is_some() && self.work() == RequestWork::Unnamed && !self.statement.is_available()
    }
}

pub type NativePageWait = PageWaitObservation<crate::activity::MssqlActivityPoint>;
pub type NativePageWaitSnapshot = PageWaitSnapshot<crate::activity::MssqlActivityPoint>;
pub const MAX_PAGE_WAIT_OBSERVATIONS: usize = 64;
pub const MSSQL_TEMPDB_PRIMARY_FILE_KIND: &str = "sql-server-tempdb-primary-file";
pub const MSSQL_SHARED_TEMPDB_DATABASE_KIND: &str = "sql-server-shared-tempdb";
const PAGE_WAIT_TASK_POPULATION_KEY_DOMAIN: &str = "page-wait-task-population-v1";

pub fn task_population_focus_key(activity: &impl serde::Serialize) -> Result<String> {
    culprit_protocol::capture_id(&(PAGE_WAIT_TASK_POPULATION_KEY_DOMAIN, activity))
}

/// Page-wait target captures are transient point samples and never claim complete scope.
pub fn validates_target_coverage(sources: &[culprit_model::StateSourceCoverage]) -> bool {
    sources.iter().all(|source| !source.complete_scope)
}

/// Shared page-wait targets (such as shared tempdb) carry no database writability requirement.
pub const fn investigation_database_writable(
    is_shared_target: bool,
    participant_writable: Option<bool>,
) -> Option<Option<bool>> {
    if is_shared_target { None } else { Some(participant_writable) }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum PageWaitResolution {
    ObservedAtBothBounds,
    OutsideDatabase,
    Unsupported,
    PermissionDenied,
    Unavailable,
    ChangedMetadata,
    UnverifiedSource,
    UnrecognizedAddress,
    Limit,
    /// Nobody waited for the page any more when it was looked up, or the request belongs to another database than the
    /// page. `read_once` says what the page belonged to at that moment.
    ReadOnce,
}

use culprit_mssql_portable::reports::page_holders::PageWriterTargetState;
pub use culprit_mssql_portable::reports::page_holders::{PageWaitRelation, PageWaitRequestState};

pub trait RequestPageEvidence: Sized {
    fn admits_wait_relation(self, wait: PageWaitRelation) -> bool;
    fn permits_page_lookup(self, wait: PageWaitRelation) -> bool;
    /// The request didn't wait for the page any more. Without a certain answer it isn't over.
    fn ends_wait(self, wait: PageWaitRelation) -> bool;
}

impl RequestPageEvidence for PageWaitRequestState {
    fn admits_wait_relation(self, wait: PageWaitRelation) -> bool {
        self == Self::SameStatement || wait == PageWaitRelation::Unqualified
    }

    fn permits_page_lookup(self, wait: PageWaitRelation) -> bool {
        self == Self::SameStatement && wait == PageWaitRelation::OriginalObserved
    }

    fn ends_wait(self, wait: PageWaitRelation) -> bool {
        match self {
            Self::Missing | Self::Changed => true,
            Self::SameStatement => matches!(wait, PageWaitRelation::NoLongerObserved | PageWaitRelation::Different),
            Self::Unverified => false,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct PageWaitRecheck {
    pub observed_at: String,
    pub request: PageWaitRequestState,
    pub wait: PageWaitRelation,
}

impl PageWaitRecheck {
    pub fn is_valid(&self) -> bool {
        canonical_time(&self.observed_at).is_ok() && self.request.admits_wait_relation(self.wait)
    }
}

pub use culprit_mssql_portable::reports::page_waits::{
    PageHeaderFacts, PageTargetIdentityBasis, PageWaitObject, PageWaitTargetKind,
};

/// SQL Server's native numeric header layout, not a cross-provider page-type convention or proof of an owner.
/// A provider must also observe rowstore catalog type 1/2 before publishing an index leaf/branch classification.
/// LIMITED can omit the version while retaining numeric fields that qualify a known layout; no version is inferred.
/// A present unfamiliar version cannot use the known layout.
/// Native types 8/9/10/11 are demonstrated by the storage-engine author:
/// https://www.sqlskills.com/blogs/paul/inside-the-storage-engine-using-dbcc-page-and-dbcc-ind-to-find-out-if-page-splits-ever-roll-back/
/// Header fields and LIMITED semantics:
/// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-db-page-info-transact-sql
pub fn classify_sql_server_page_header(header: &PageHeaderFacts) -> PageWaitTargetKind {
    if header.header_version.is_some_and(|version| version != 1) {
        return PageWaitTargetKind::Unclassified;
    }
    match (header.page_type, header.level, header.index_id.as_deref()) {
        (Some(8), _, _) => PageWaitTargetKind::Gam,
        (Some(9), _, _) => PageWaitTargetKind::Sgam,
        (Some(10), _, _) => PageWaitTargetKind::Iam,
        (Some(11), _, _) => PageWaitTargetKind::Pfs,
        (Some(1), Some(0), Some("0")) => PageWaitTargetKind::HeapData,
        (Some(1 | 2), Some(0), Some(index)) if index.parse::<i32>().is_ok_and(|id| id > 0) => {
            PageWaitTargetKind::IndexLeaf
        }
        (Some(2), Some(level), Some(index)) if level > 0 && index.parse::<i32>().is_ok_and(|id| id > 0) => {
            PageWaitTargetKind::IndexBranch
        }
        _ => PageWaitTargetKind::Unclassified,
    }
}

/// Source-decoded coordinates of the originally observed wait. Native syntax and incarnation identities remain
/// provider-owned; these coordinates bind later header evidence to the requested page without reparsing raw text.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct PageWaitAddress {
    pub database_id: u32,
    pub file_id: u32,
    pub page_id: u32,
}

impl PageWaitAddress {
    pub fn is_valid(&self) -> bool {
        self.database_id > 0 && self.file_id > 0
    }

    pub fn matches_header(&self, header: &PageHeaderFacts) -> bool {
        self.database_id == header.database_id && self.file_id == header.file_id && self.page_id == header.page_id
    }
}

fn valid_header(header: &PageHeaderFacts) -> bool {
    header.database_id > 0
        && header.file_id > 0
        && [&header.object_id, &header.index_id, &header.partition_id, &header.allocation_unit_id]
            .into_iter()
            .flatten()
            .all(|value| value.len() <= 21 && value.parse::<i64>().is_ok())
        && header.lsn.as_deref().is_none_or(identifier)
}

pub type PageTargetScope =
    culprit_mssql_portable::reports::page_waits::PageTargetScope<culprit_protocol::NativeReadContext>;

pub trait PageScopeAdmission {
    fn is_valid(&self) -> bool;
    /// Content binding only. This does not manufacture native authority or a new physical generation: the
    /// provider must independently verify the resource, native identities and source bounds.
    fn bind_identities(
        &self,
        database: NativeIdentity,
        file: NativeIdentity,
    ) -> Result<(NativeIdentity, NativeIdentity)>;
}

impl PageScopeAdmission for PageTargetScope {
    fn is_valid(&self) -> bool {
        match self {
            Self::RequestDatabase => true,
            Self::SharedResource { context } => {
                context.has_qualified_local_owner()
                    && matches!((&context.target, &context.partition), (
                        CollectionTarget::Shared(resource),
                        SourcePartition::InstanceLocal { member: Some(member), .. }
                    ) if resource == member)
            }
        }
    }
    fn bind_identities(
        &self,
        database: NativeIdentity,
        file: NativeIdentity,
    ) -> Result<(NativeIdentity, NativeIdentity)> {
        let Some(scope) = binding_key(self)? else { return Ok((database, file)) };
        let database = database.qualified("page_target_scope", &scope);
        let database_key = digest(
            &serde_json::to_vec(&database)
                .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?,
        );
        let file = file.qualified("page_target_scope", scope).qualified("page_target_database", database_key);
        Ok((database, file))
    }
}

fn binding_key(target: &PageTargetScope) -> Result<Option<String>> {
    match target {
        PageTargetScope::RequestDatabase => Ok(None),
        PageTargetScope::SharedResource { context } => {
            if !target.is_valid() {
                return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
            }
            serde_json::to_vec(&(&context.target, &context.partition))
                .map(|bytes| Some(digest(&bytes)))
                .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
        }
    }
}

fn matches_identities(target: &PageTargetScope, database: &NativeIdentity, file: &NativeIdentity) -> bool {
    let Ok(Some(scope)) = binding_key(target) else {
        return matches!(target, PageTargetScope::RequestDatabase)
            && !database.qualifiers.contains_key("page_target_scope")
            && !file.qualifiers.contains_key("page_target_scope")
            && !file.qualifiers.contains_key("page_target_database");
    };
    let Ok(bytes) = serde_json::to_vec(database) else { return false };
    database.qualifiers.get("page_target_scope") == Some(&scope)
        && file.qualifiers.get("page_target_scope") == Some(&scope)
        && file.qualifiers.get("page_target_database") == Some(&digest(&bytes))
}

pub type MappedPageTarget =
    culprit_mssql_portable::reports::page_waits::MappedPageTarget<culprit_protocol::NativeReadContext>;

/// Index-wide point counters are independent of the request's short-lived wait and the page's later mapping.
/// Equal endpoint catalog observations do not establish a continuous counter epoch or an individual latch owner.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum PageIndexOperationRelation {
    CheckedTarget,
    ChangedTarget,
    UnverifiedTarget,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum PageIndexOperations {
    Observed {
        observed_at: String,
        counters: Box<MssqlIndexOperations>,
        partition_id: Option<String>,
        object: Option<NativeIdentity>,
        relation: PageIndexOperationRelation,
    },
    Missing,
    PermissionDenied,
    Unavailable,
}

impl PageIndexOperations {
    /// Structural equality is necessary for a link, but the provider must also qualify source/catalog bounds.
    pub fn matches_target(&self, target: &MappedPageTarget) -> bool {
        let Self::Observed { counters, partition_id, object, .. } = self else { return false };
        let identity = &counters.identity;
        target.header.database_id == identity.database_id
            && target.header.object_id.as_deref().and_then(|id| id.parse::<u32>().ok()) == Some(identity.object_id)
            && target.header.index_id.as_deref().and_then(|id| id.parse::<u32>().ok()) == Some(identity.index_id)
            && partition_id.is_some()
            && target.header.partition_id == *partition_id
            && object.is_some()
            && target.object.as_ref().map(|target| &target.native) == object.as_ref()
    }

    fn fits_observation<Request: PageWaitRequest>(
        &self,
        observation: &PageWaitObservation<Request>,
        bounds: &ObservationBounds,
    ) -> bool {
        let Some(address) = observation.observed_address else { return false };
        if !works_there(observation.request.scope()) {
            return false;
        }
        let Self::Observed { observed_at, counters, partition_id, object, relation } = self else { return true };
        if observation.request.scope() != ActivityScopeBasis::RequestDatabase {
            return false;
        }
        let identity = &counters.identity;
        counters.is_valid()
            && identity.database_id == address.database_id
            && identity.database_id <= i16::MAX as u32
            && identity.object_id <= i32::MAX as u32
            && identity.index_id <= i32::MAX as u32
            && identity.partition_number <= i32::MAX as u32
            && bounds.contains(observed_at)
            && partition_id.as_deref().is_none_or(|id| id.len() <= 21 && id.parse::<i64>().is_ok_and(|id| id > 0))
            && object.as_ref().is_none_or(|object| object.is_valid() && object.id == identity.object_id.to_string())
            && (*relation != PageIndexOperationRelation::CheckedTarget
                || observation.target.as_ref().is_some_and(|target| self.matches_target(target)))
    }
}

pub trait MappedPageIdentity: Sized {
    fn is_valid(&self) -> bool;
    /// A stable catalog/file relation at checked bounds, not proof of uninterrupted physical page identity.
    /// LSNs and next-page links may change during legitimate writes and do not supply an incarnation.
    fn writer_target_key(&self) -> Result<String>;
    /// Whether anybody can tell later that the page still belongs to the same table or index.
    fn is_identified(&self) -> bool;
    /// Whether the page still belongs to what it belonged to. `None` if nobody can tell.
    fn is_still(&self, original: &Self) -> Option<bool>;
    /// The same as the answer to a question about the page says it.
    fn state_since(&self, original: &Self) -> PageWriterTargetState {
        match self.is_still(original) {
            Some(true) => PageWriterTargetState::CurrentMapped,
            Some(false) => PageWriterTargetState::ChangedTarget,
            None => PageWriterTargetState::Unavailable,
        }
    }
}

/// What the header of a page says about where it belongs. Everybody who may read a page sees these numbers.
fn numbers_key(target: &MappedPageTarget) -> Option<String> {
    let header = &target.header;
    let belongs_to = (
        header.object_id.as_deref()?,
        header.index_id.as_deref()?,
        header.partition_id.as_deref()?,
        header.allocation_unit_id.as_deref()?,
    );
    let is_of_a_table = matches!(
        classify_sql_server_page_header(header),
        PageWaitTargetKind::IndexLeaf | PageWaitTargetKind::IndexBranch | PageWaitTargetKind::HeapData
    );
    if !is_of_a_table || !target.is_valid() || !matches!(target.scope, PageTargetScope::RequestDatabase) {
        return None;
    }
    let place = (&target.database, &target.file, header.database_id, header.file_id, header.page_id);
    hash(&("mssql-page-numbers-v1", place, header.page_type, header.level, belongs_to)).ok()
}

impl MappedPageIdentity for MappedPageTarget {
    fn is_valid(&self) -> bool {
        self.scope.is_valid()
            && self.database.is_valid()
            && self.file.is_valid()
            && matches_identities(&self.scope, &self.database, &self.file)
            && match self.identity_basis {
                PageTargetIdentityBasis::LocalTempdbPrimaryFileEpoch => has_tempdb_primary_allocation_identity(self),
                _ => !self.file.qualifiers.get("kind").is_some_and(|kind| kind == MSSQL_TEMPDB_PRIMARY_FILE_KIND),
            }
            && valid_header(&self.header)
            && (self.kind == PageWaitTargetKind::Unclassified
                || self.kind == classify_sql_server_page_header(&self.header))
            && self.object.as_ref().is_none_or(names_a_table)
            && self.object_lookup.as_ref().is_none_or(|lookup| self.object.is_none() && lookup.is_valid())
    }
    fn writer_target_key(&self) -> Result<String> {
        let Some(object) = &self.object else { return Err(culprit_model::locate_error!(invalid())) };
        let index_type = object.native.qualifiers.get("index_type").map(String::as_str);
        let index_id = self.header.index_id.as_deref();
        let catalog_index = object.native.qualifiers.get("index_id").map(String::as_str);
        let qualified_index = match self.kind {
            PageWaitTargetKind::HeapData => {
                index_type == Some("0") && index_id == Some("0") && object.index_name.is_none()
            }
            PageWaitTargetKind::IndexLeaf | PageWaitTargetKind::IndexBranch => {
                matches!(index_type, Some("1" | "2"))
                    && object.index_name.is_some()
                    && index_id
                        .is_some_and(|id| id.parse::<i32>().is_ok_and(|value| value > 0 && value.to_string() == id))
            }
            _ => false,
        };
        if !self.is_valid()
            || !matches!(self.scope, PageTargetScope::RequestDatabase)
            || !matches!(
                self.kind,
                PageWaitTargetKind::IndexLeaf | PageWaitTargetKind::IndexBranch | PageWaitTargetKind::HeapData
            )
            || self.header.object_id.as_deref() != Some(object.native.id.as_str())
            || !object.native.qualifiers.contains_key("created_without_offset")
            || !object.native.qualifiers.contains_key("modified_without_offset")
            || !qualified_index
            || catalog_index != index_id
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        hash(&(
            "mssql-page-writer-target-v1",
            &self.database,
            &self.file,
            self.kind,
            self.header.database_id,
            self.header.file_id,
            self.header.page_id,
            &self.header.object_id,
            &self.header.index_id,
            &self.header.partition_id,
            &self.header.allocation_unit_id,
            object,
        ))
    }
    fn is_identified(&self) -> bool {
        // Without a name there has to be a reason for it. Otherwise the catalog and the header contradict each other.
        self.writer_target_key().is_ok() || self.object_lookup.is_some() && numbers_key(self).is_some()
    }
    fn is_still(&self, original: &Self) -> Option<bool> {
        if !self.is_identified() || !original.is_identified() {
            return None;
        }
        // The names and dates of the catalog say more, and a login without VIEW DEFINITION sees neither.
        match (self.writer_target_key(), original.writer_target_key()) {
            (Ok(now), Ok(before)) => Some(now == before),
            _ => Some(numbers_key(self)? == numbers_key(original)?),
        }
    }
}

fn names_a_table(object: &PageWaitObject) -> bool {
    object.native.is_valid()
        && identifier(&object.schema)
        && identifier(&object.name)
        && object.index_name.as_deref().is_none_or(identifier)
}

fn has_tempdb_primary_allocation_identity(target: &MappedPageTarget) -> bool {
    let PageTargetScope::SharedResource { context } = &target.scope else { return false };
    let CollectionTarget::Shared(resource) = &context.target else { return false };
    let SourcePartition::InstanceLocal { epoch: Some(epoch), .. } = &context.partition else { return false };
    resource.engine == crate::ID
        && resource.kind == SharedResourceKind::Instance
        && target.database.id == "2"
        && target.database.qualifiers.get("kind").is_some_and(|kind| kind == MSSQL_SHARED_TEMPDB_DATABASE_KIND)
        && target.database.qualifiers.get("instance_epoch") == Some(epoch)
        && target.database.qualifiers.get("database_created_without_offset").is_some_and(|at| valid_local_time(at))
        && target.database.qualifiers.contains_key("database_guid")
        && target.database.qualifiers.contains_key("recovery_fork_guid")
        && target.file.id == "1"
        && target.file.qualifiers.get("kind").is_some_and(|kind| kind == MSSQL_TEMPDB_PRIMARY_FILE_KIND)
        && target.file.qualifiers.get("file_type").is_some_and(|kind| kind == "0")
        && target.file.qualifiers.get("file_state").is_some_and(|state| state == "0")
        && ["file_guid", "create_lsn", "drop_lsn"].iter().all(|key| !target.file.qualifiers.contains_key(*key))
        && target.header.database_id == 2
        && target.header.file_id == 1
        && target.header.object_id.is_none()
        && target.object.is_none()
        && matches!(target.kind, PageWaitTargetKind::Pfs | PageWaitTargetKind::Gam | PageWaitTargetKind::Sgam)
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct PageWaitObservation<Request> {
    pub source: String,
    pub observed_from: String,
    pub observed_until: String,
    /// The originally observed waiter. It remains historical context if later request checks fail.
    pub request: Request,
    /// A native task wait is distinct from the coordinator's request-level wait. Addresses identify only the
    /// observed task slot; they do not establish a persistent task generation or an owner session incarnation.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub task_wait: Option<MssqlPageTaskWait>,
    /// Later request and wait-state checks do not rewrite the originally observed participant or page address.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub before_check: Option<PageWaitRecheck>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub after_check: Option<PageWaitRecheck>,
    /// Source-scoped native statement/plan handles and offsets agreed at both request checks; not global IDs.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub statement_identity: Option<NativeIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub plan_identity: Option<NativeIdentity>,
    pub resource: ObservedWaitResource,
    /// None means the original raw wait could not be decoded into qualified page coordinates. It remains visible
    /// as unresolved evidence and cannot acquire a mapped header.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub observed_address: Option<PageWaitAddress>,
    pub resolution: PageWaitResolution,
    pub target: Option<Box<MappedPageTarget>>,
    /// Independently observed index counters remain available when a later page/catalog check cannot link them.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub index_operations: Option<PageIndexOperations>,
    /// What the page belonged to at one moment. Only `target` was checked before and after a wait that went on.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub read_once: Option<PageReadOnce>,
}

/// Borrowed native inputs for explanation and validation, without replacing the original coordinator context.
pub struct PageWaitObservedWait<'a> {
    pub native_type: Option<&'a str>,
    pub elapsed_ms: Option<Counter>,
    pub resource: &'a ObservedWaitResource,
}

impl<Request> PageWaitObservation<Request> {
    pub fn map_request<Bound>(self, bind: impl FnOnce(Request) -> Bound) -> PageWaitObservation<Bound> {
        PageWaitObservation {
            source: self.source,
            observed_from: self.observed_from,
            observed_until: self.observed_until,
            request: bind(self.request),
            task_wait: self.task_wait,
            before_check: self.before_check,
            after_check: self.after_check,
            statement_identity: self.statement_identity,
            plan_identity: self.plan_identity,
            resource: self.resource,
            observed_address: self.observed_address,
            resolution: self.resolution,
            target: self.target,
            index_operations: self.index_operations,
            read_once: self.read_once,
        }
    }
}

/// The same page source and task coordinates must be present in a detached signal and a mapped focus.
pub(crate) fn matches_page_receipt(
    parent: &culprit_protocol::DiagnosticEvidenceRef,
    receipt: &culprit_protocol::DiagnosticEvidenceRef,
    request: &ActivityKey,
    resource: &ObservedWaitResource,
    task: Option<&MssqlPageTaskWait>,
) -> bool {
    parent.capture != receipt.capture
        && parent.source_scope_id != receipt.source_scope_id
        && matches!(&receipt.native_key, culprit_protocol::NativeRecordIdentity::Operational { source, key }
        if source == crate::read_sources::activity::PAGE_WAIT_TARGETS.id
            && page_key(request, resource, task).is_ok_and(|expected| expected == *key))
}

fn page_key(
    request: &ActivityKey,
    resource: &ObservedWaitResource,
    task: Option<&MssqlPageTaskWait>,
) -> Result<String> {
    match task {
        Some(task) => hash(&(request, resource, &task.task_address, task.execution_context_id)),
        None => hash(&(request, resource)),
    }
}

impl<Request: PageWaitRequest> PageWaitObservation<Request> {
    /// The page point shows the work of the original row, or what that has become since. A point that only failed to
    /// confirm its statement still names one in its request, and proves nothing. Nothing had to be confirmed about a page
    /// that nobody could look at.
    pub fn continues(&self, original: RequestWork<'_>) -> bool {
        let known = self.waiting_statement().map(RequestWork::Statement);
        let now = known.unwrap_or_else(|| self.request.work());
        original.goes_on_as(now) && (known.is_some() || self.request.statement_identity().is_none())
    }

    pub fn observed_wait(&self) -> PageWaitObservedWait<'_> {
        match &self.task_wait {
            Some(task) => PageWaitObservedWait {
                native_type: Some(&task.wait_type),
                elapsed_ms: task.wait_duration_ms,
                resource: &task.resource,
            },
            None => PageWaitObservedWait {
                native_type: self.request.native_wait_type(),
                elapsed_ms: self.request.native_wait_elapsed_ms(),
                resource: &self.resource,
            },
        }
    }

    /// An unresolved request from another scope remains original context, never a mapped database target.
    pub fn fits_database_capture(&self, database: &str) -> bool {
        self.request.fits_database(database)
    }

    /// A database-owned follow-up cannot borrow mapping authority from a separately scoped shared resource.
    pub fn fits_database_lookup(&self, database: &str) -> bool {
        self.fits_database_capture(database)
            && self.target.as_ref().is_none_or(|target| matches!(target.scope, PageTargetScope::RequestDatabase))
    }

    pub fn key(&self) -> Result<String> {
        page_key(self.request.key(), &self.resource, self.task_wait.as_ref())
    }

    pub fn is_valid(&self) -> bool {
        let Some(bounds) = ObservationBounds::new(&self.observed_from, &self.observed_until) else { return false };
        let checks = [&self.before_check, &self.after_check];
        let statement_checked = checks
            .into_iter()
            .all(|check| check.as_ref().is_some_and(|check| check.request == PageWaitRequestState::SameStatement));
        valid_key(&self.source)
            && self.request.is_valid()
            && self.request.key().request.is_some()
            && self.statement_identity.as_ref().is_none_or(NativeIdentity::is_valid)
            && self.plan_identity.as_ref().is_none_or(NativeIdentity::is_valid)
            && (self.plan_identity.is_none() || self.statement_identity.is_some())
            && (self.statement_identity.is_none() || statement_checked)
            && (self.task_wait.is_none()
                || self.statement_identity.is_none()
                || checks
                    .into_iter()
                    .all(|check| check.as_ref().is_some_and(|check| check.wait == PageWaitRelation::OriginalObserved)))
            && (self.resolution != PageWaitResolution::UnverifiedSource || self.statement_identity.is_none())
            && checks.into_iter().flatten().all(|check| check.is_valid() && bounds.contains(&check.observed_at))
            && match (&self.before_check, &self.after_check) {
                (Some(before), Some(after)) => {
                    ObservationBounds::new(&before.observed_at, &after.observed_at).is_some()
                }
                _ => true,
            }
            && self.resource.is_valid()
            && self.observed_address.as_ref().is_none_or(PageWaitAddress::is_valid)
            && matches!(self.resource.kind, WaitResourceKind::MemoryPage | WaitResourceKind::PageIo)
            && match &self.task_wait {
                Some(task) => {
                    task.is_valid()
                        && task.matches_activity_key(self.request.key())
                        && task.observed_at == self.observed_from
                        && task.resource == self.resource
                }
                None => self.request.observed_wait_resources().contains(&self.resource),
            }
            && (self.resolution == PageWaitResolution::ObservedAtBothBounds) == self.target.is_some()
            && self.target.as_ref().is_none_or(|target| {
                target.is_valid()
                    && works_there(self.request.scope())
                    && self.observed_address.as_ref().is_some_and(|address| address.matches_header(&target.header))
                    && match &target.scope {
                        PageTargetScope::RequestDatabase => self.request.scope() == ActivityScopeBasis::RequestDatabase,
                        PageTargetScope::SharedResource { context } => {
                            let Some(shared) = ObservationBounds::new(&context.observed_from, &context.observed_until)
                            else {
                                return false;
                            };
                            shared.contains(&self.observed_from)
                                && bounds.contains(&context.observed_until)
                                && checks.into_iter().flatten().all(|check| shared.contains(&check.observed_at))
                        }
                    }
            })
            && self.index_operations.as_ref().is_none_or(|point| point.fits_observation(self, &bounds))
            && self.fits_read_once(&bounds)
    }

    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        self.request.redact_for_grammar(grammar);
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct PageWaitSnapshot<Request> {
    pub source: String,
    pub observed_from: String,
    pub observed_until: String,
    pub observations: Vec<PageWaitObservation<Request>>,
}

impl<Request: PageWaitRequest> PageWaitSnapshot<Request> {
    /// Check the original request's database claim before publication can collapse detached labels.
    pub fn is_valid_for_database(&self, database: &str) -> bool {
        self.is_valid() && self.observations.iter().all(|row| row.fits_database_capture(database))
    }

    pub fn is_valid(&self) -> bool {
        let Some(bounds) = ObservationBounds::new(&self.observed_from, &self.observed_until) else {
            return false;
        };
        let mut keys = BTreeSet::new();
        valid_key(&self.source)
            && self.observations.len() <= MAX_PAGE_WAIT_OBSERVATIONS
            && self.observations.iter().all(|row| {
                row.is_valid()
                    && row.source == self.source
                    && bounds.contains(&row.observed_from)
                    && bounds.contains(&row.observed_until)
                    && row.target.as_ref().is_none_or(|target| match &target.scope {
                        PageTargetScope::RequestDatabase => true,
                        PageTargetScope::SharedResource { context } => {
                            bounds.contains(&context.observed_from) && bounds.contains(&context.observed_until)
                        }
                    })
                    && row.key().is_ok_and(|key| keys.insert(key))
            })
    }
}

fn hash(value: &impl Serialize) -> Result<String> {
    culprit_model::Digest::json(value)
        .map(culprit_model::Digest::into_string)
        .map_err(|_| culprit_model::locate_error!(invalid()))
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod scope_policy_tests {
    use super::*;

    #[test]
    fn shared_page_wait_investigations_omit_database_writability_and_database_targets_keep_participant_flag() {
        assert_eq!(investigation_database_writable(true, Some(true)), None);
        assert_eq!(investigation_database_writable(true, None), None);
        assert_eq!(investigation_database_writable(false, Some(true)), Some(Some(true)));
        assert_eq!(investigation_database_writable(false, Some(false)), Some(Some(false)));
        assert_eq!(investigation_database_writable(false, None), Some(None));
    }
}

#[cfg(test)]
mod tests;
