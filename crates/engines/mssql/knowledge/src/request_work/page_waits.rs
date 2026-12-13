//! Mapping an observed wait target identifies current metadata and affected participants. It does not establish
//! continuous page identity, an allocation's origin or the request that owns a transient latch.
pub mod budget;
use super::participant::RequestObservation;
use crate::catalog::index_operations::MssqlIndexOperations;
use culprit_model::{
    ActivityKey, ActivityScopeBasis, Counter, NativeIdentity, Result, SharedResourceKind,
    dialect::GrammarProfile,
    identity::valid_activity_label as identifier,
    ids::valid_evidence_key as valid_key,
    plan::digest,
    time::{ObservationBounds, canonical_time, valid_local_time},
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::{CollectionStop, CollectionTarget, NativeReadContext, SourcePartition};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

pub mod capture;
pub mod holders;
pub mod report;
mod resource;
mod tasks;
pub mod writers;
pub use resource::same_sql_server_page;
pub use tasks::MssqlPageTaskWait;

pub trait PageWaitRequest: RequestObservation {
    fn native_wait_type(&self) -> Option<&str>;
    fn native_wait_elapsed_ms(&self) -> Option<&str>;
    fn observed_wait_resources(&self) -> &[ObservedWaitResource];
}

impl PageWaitRequest for crate::activity::MssqlActivityPoint {
    fn native_wait_type(&self) -> Option<&str> {
        self.wait.as_ref().and_then(|wait| wait.native_type.as_deref())
    }
    fn native_wait_elapsed_ms(&self) -> Option<&str> {
        self.wait.as_ref().and_then(|wait| wait.elapsed_ms.as_deref())
    }
    fn observed_wait_resources(&self) -> &[ObservedWaitResource] {
        self.wait.as_ref().map_or(&[], |wait| wait.identified_resources.as_slice())
    }
}

pub type NativePageWait = PageWaitObservation<crate::activity::MssqlActivityPoint>;
pub type NativePageWaitSnapshot = PageWaitSnapshot<crate::activity::MssqlActivityPoint>;
pub const MAX_PAGE_WAIT_OBSERVATIONS: usize = 64;
pub const MSSQL_TEMPDB_PRIMARY_FILE_KIND: &str = "sql-server-tempdb-primary-file";
pub const MSSQL_SHARED_TEMPDB_DATABASE_KIND: &str = "sql-server-shared-tempdb";
const PAGE_WAIT_TASK_POPULATION_KEY_DOMAIN: &str = "page-wait-task-population-v1";

pub fn task_population_focus_key(activity: &impl serde::Serialize) -> Result<String> {
    serde_json::to_vec(&(PAGE_WAIT_TASK_POPULATION_KEY_DOMAIN, activity))
        .map(|bytes| digest(&bytes))
        .map_err(|_| CollectionStop::InvalidPage.error())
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
}

/// Whether the later native request still matches the originally observed generation and statement identity.
/// This is independent of whether its short-lived page wait remains active.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum PageWaitRequestState {
    SameStatement,
    Missing,
    Changed,
    Unverified,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum PageWaitRelation {
    OriginalObserved,
    NoLongerObserved,
    Different,
    Unqualified,
}

impl PageWaitRequestState {
    pub fn admits_wait_relation(self, wait: PageWaitRelation) -> bool {
        self == Self::SameStatement || wait == PageWaitRelation::Unqualified
    }

    pub fn permits_page_lookup(self, wait: PageWaitRelation) -> bool {
        self == Self::SameStatement && wait == PageWaitRelation::OriginalObserved
    }

    /// Only a newer point from the same source can prove that the original participant disappeared.
    pub fn confirms_disappearance(
        self,
        wait: PageWaitRelation,
        last_positive_at: &str,
        matched_source_until: Option<&str>,
    ) -> bool {
        self == Self::Missing
            && wait == PageWaitRelation::Unqualified
            && matched_source_until.is_some_and(|until| ObservationBounds::new(last_positive_at, until).is_some())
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

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum PageTargetIdentityBasis {
    DatabaseIncarnation,
    LocalDatabaseFileEpoch,
    /// The nondroppable tempdb primary file inside one verified native instance/process and database epoch.
    /// This is not a persistent file GUID, continuous page identity, latch owner or cause attribution.
    LocalTempdbPrimaryFileEpoch,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum PageWaitTargetKind {
    IndexLeaf,
    IndexBranch,
    HeapData,
    Pfs,
    Gam,
    Sgam,
    Iam,
    Unclassified,
}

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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct PageHeaderFacts {
    pub database_id: u32,
    pub file_id: u32,
    pub page_id: u32,
    pub header_version: Option<u32>,
    pub page_type: Option<u32>,
    pub level: Option<u32>,
    /// Native identifiers preserve signed representations; they are not nonnegative counters.
    pub object_id: Option<String>,
    pub index_id: Option<String>,
    pub partition_id: Option<String>,
    pub allocation_unit_id: Option<String>,
    pub lsn: Option<String>,
    pub next_file_id: Option<u32>,
    pub next_page_id: Option<u32>,
}

impl PageHeaderFacts {
    fn is_valid(&self) -> bool {
        self.database_id > 0
            && self.file_id > 0
            && [&self.object_id, &self.index_id, &self.partition_id, &self.allocation_unit_id]
                .into_iter()
                .flatten()
                .all(|value| value.len() <= 21 && value.parse::<i64>().is_ok())
            && self.lsn.as_deref().is_none_or(identifier)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct PageWaitObject {
    pub native: NativeIdentity,
    pub schema: String,
    pub name: String,
    pub index_name: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum PageTargetScope {
    RequestDatabase,
    /// The native resource reader's authority is independent of the affected request's database.
    SharedResource {
        context: Box<NativeReadContext>,
    },
}

impl PageTargetScope {
    pub fn is_valid(&self) -> bool {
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

    /// Content binding only. This does not manufacture native authority or a new physical generation: the
    /// provider must independently verify the resource, native identities and source bounds.
    pub fn bind_identities(
        &self,
        database: NativeIdentity,
        file: NativeIdentity,
    ) -> Result<(NativeIdentity, NativeIdentity)> {
        let Some(scope) = self.binding_key()? else { return Ok((database, file)) };
        let database = database.qualified("page_target_scope", &scope);
        let database_key = digest(
            &serde_json::to_vec(&database)
                .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?,
        );
        let file = file.qualified("page_target_scope", scope).qualified("page_target_database", database_key);
        Ok((database, file))
    }

    fn binding_key(&self) -> Result<Option<String>> {
        match self {
            Self::RequestDatabase => Ok(None),
            Self::SharedResource { context } => {
                if !self.is_valid() {
                    return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
                }
                serde_json::to_vec(&(&context.target, &context.partition))
                    .map(|bytes| Some(digest(&bytes)))
                    .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
            }
        }
    }

    fn matches_identities(&self, database: &NativeIdentity, file: &NativeIdentity) -> bool {
        let Ok(Some(scope)) = self.binding_key() else {
            return matches!(self, Self::RequestDatabase)
                && !database.qualifiers.contains_key("page_target_scope")
                && !file.qualifiers.contains_key("page_target_scope")
                && !file.qualifiers.contains_key("page_target_database");
        };
        let Ok(bytes) = serde_json::to_vec(database) else { return false };
        database.qualifiers.get("page_target_scope") == Some(&scope)
            && file.qualifiers.get("page_target_scope") == Some(&scope)
            && file.qualifiers.get("page_target_database") == Some(&digest(&bytes))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MappedPageTarget {
    pub scope: PageTargetScope,
    pub identity_basis: PageTargetIdentityBasis,
    pub database: NativeIdentity,
    pub file: NativeIdentity,
    pub header: PageHeaderFacts,
    pub kind: PageWaitTargetKind,
    /// Missing catalog visibility preserves the header without inventing an object or index label.
    pub object: Option<PageWaitObject>,
}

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
        if observation.request.scope() != ActivityScopeBasis::RequestDatabase {
            return false;
        }
        let Self::Observed { observed_at, counters, partition_id, object, relation } = self else { return true };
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

impl MappedPageTarget {
    pub fn is_valid(&self) -> bool {
        self.scope.is_valid()
            && self.database.is_valid()
            && self.file.is_valid()
            && self.scope.matches_identities(&self.database, &self.file)
            && match self.identity_basis {
                PageTargetIdentityBasis::LocalTempdbPrimaryFileEpoch => self.has_tempdb_primary_allocation_identity(),
                _ => !self.file.qualifiers.get("kind").is_some_and(|kind| kind == MSSQL_TEMPDB_PRIMARY_FILE_KIND),
            }
            && self.header.is_valid()
            && (self.kind == PageWaitTargetKind::Unclassified
                || self.kind == classify_sql_server_page_header(&self.header))
            && self.object.as_ref().is_none_or(|object| {
                object.native.is_valid()
                    && identifier(&object.schema)
                    && identifier(&object.name)
                    && object.index_name.as_deref().is_none_or(identifier)
            })
    }

    fn has_tempdb_primary_allocation_identity(&self) -> bool {
        let PageTargetScope::SharedResource { context } = &self.scope else { return false };
        let CollectionTarget::Shared(resource) = &context.target else { return false };
        let SourcePartition::InstanceLocal { epoch: Some(epoch), .. } = &context.partition else { return false };
        resource.engine == crate::ID
            && resource.kind == SharedResourceKind::Instance
            && self.database.id == "2"
            && self.database.qualifiers.get("kind").is_some_and(|kind| kind == MSSQL_SHARED_TEMPDB_DATABASE_KIND)
            && self.database.qualifiers.get("instance_epoch") == Some(epoch)
            && self.database.qualifiers.get("database_created_without_offset").is_some_and(|at| valid_local_time(at))
            && self.database.qualifiers.contains_key("database_guid")
            && self.database.qualifiers.contains_key("recovery_fork_guid")
            && self.file.id == "1"
            && self.file.qualifiers.get("kind").is_some_and(|kind| kind == MSSQL_TEMPDB_PRIMARY_FILE_KIND)
            && self.file.qualifiers.get("file_type").is_some_and(|kind| kind == "0")
            && self.file.qualifiers.get("file_state").is_some_and(|state| state == "0")
            && ["file_guid", "create_lsn", "drop_lsn"].iter().all(|key| !self.file.qualifiers.contains_key(*key))
            && self.header.database_id == 2
            && self.header.file_id == 1
            && self.header.object_id.is_none()
            && self.object.is_none()
            && matches!(self.kind, PageWaitTargetKind::Pfs | PageWaitTargetKind::Gam | PageWaitTargetKind::Sgam)
    }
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
}

/// Borrowed native inputs for explanation and validation, without replacing the original coordinator context.
pub struct PageWaitObservedWait<'a> {
    pub native_type: Option<&'a str>,
    pub elapsed_ms: Option<&'a str>,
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
        }
    }
}

impl<Request: PageWaitRequest> PageWaitObservation<Request> {
    pub fn observed_wait(&self) -> PageWaitObservedWait<'_> {
        match &self.task_wait {
            Some(task) => PageWaitObservedWait {
                native_type: Some(&task.wait_type),
                elapsed_ms: task.wait_duration_ms.as_deref(),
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
        let bytes = match &self.task_wait {
            Some(task) => {
                serde_json::to_vec(&(self.request.key(), &self.resource, &task.task_address, task.execution_context_id))
            }
            None => serde_json::to_vec(&(self.request.key(), &self.resource)),
        };
        bytes.map(|value| digest(&value)).map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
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
                    && self.request.scope() == ActivityScopeBasis::RequestDatabase
                    && self.observed_address.as_ref().is_some_and(|address| address.matches_header(&target.header))
                    && match &target.scope {
                        PageTargetScope::RequestDatabase => true,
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

impl MappedPageTarget {
    /// A stable catalog/file relation at checked bounds, not proof of uninterrupted physical page identity.
    /// LSNs and next-page links may change during legitimate writes and do not supply an incarnation.
    pub fn writer_target_key(&self) -> Result<String> {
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
}
fn hash(value: &impl Serialize) -> Result<String> {
    serde_json::to_vec(value).map(|bytes| digest(&bytes)).map_err(|_| culprit_model::locate_error!(invalid()))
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
mod tests {
    use super::*;
    use culprit_model::{StateSourceCoverage, valid_digest};

    #[test]
    fn task_population_focus_key_is_deterministic_domain_separated_and_valid_digest() {
        let first = task_population_focus_key(&"activity-a").unwrap();
        let repeat = task_population_focus_key(&"activity-a").unwrap();
        let other = task_population_focus_key(&"activity-b").unwrap();
        assert!(valid_digest(&first));
        assert_eq!(first, repeat);
        assert_ne!(first, other);
    }

    #[test]
    fn validates_target_coverage_rejects_any_complete_scope_source() {
        let partial = StateSourceCoverage::observed("page_wait_targets".into(), 1, false);
        let complete = StateSourceCoverage::observed("page_wait_targets".into(), 1, true);
        assert!(validates_target_coverage(&[]));
        assert!(validates_target_coverage(std::slice::from_ref(&partial)));
        assert!(!validates_target_coverage(std::slice::from_ref(&complete)));
        assert!(!validates_target_coverage(&[partial, complete]));
    }
}
