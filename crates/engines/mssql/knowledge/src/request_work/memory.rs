//! Current execution reservations are distinct from allocation classes, retained plan bytes and historical peaks.
//! A generation-checked request is an observed participant. Its current statement is context, not proof of which
//! statement acquired the reservation, and a waiting participant is affected rather than a memory owner.
use super::participant::RequestObservation;
use culprit_model::{
    ActivityScopeBasis, Counter, MeasurementScope, NativeIdentity, Result,
    dialect::GrammarProfile,
    identity::native_properties_valid,
    ids::valid_evidence_key as valid_key,
    plan::digest,
    time::{ObservationBounds, canonical_time, valid_local_time},
};
use culprit_protocol::{CollectionStop, CollectionTarget, NativeReadContext, SourcePartition};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

pub mod capture;
pub mod focus;
pub mod focused;
pub mod incident;
pub mod output_retention;
pub mod participants;
pub mod receipts;
pub mod report;
mod workload_group_tempdb;
pub use workload_group_tempdb::{MssqlStoredTempdbDataLimits, MssqlWorkloadGroupTempdbObservation};

fn valid_counter(value: &str) -> bool {
    Counter::from_native_decimal(value).is_some()
}

pub const MAX_REQUEST_MEMORY_OBSERVATIONS: usize = 4096;

/// The source and its native point clock remain available for empty reads and embedding-provider sources.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct RequestMemorySnapshot<Request> {
    pub context: NativeReadContext,
    pub source: String,
    pub observed_at: String,
    pub observations: Vec<ExecutionGrantObservation<Request>>,
}

impl<Request: RequestObservation> RequestMemorySnapshot<Request> {
    /// Check the original request's database claim before publication can collapse detached labels.
    pub fn is_valid_for_database(&self, database: &str) -> bool {
        self.is_valid() && self.observations.iter().all(|row| row.fits_database_capture(database))
    }

    pub fn is_valid(&self) -> bool {
        let Ok(at) = canonical_time(&self.observed_at) else { return false };
        let Some(database) = self.context.target.database() else { return false };
        let mut keys = BTreeSet::new();
        self.context.is_valid()
            && matches!(self.context.partition, SourcePartition::InstanceLocal { .. })
            && ObservationBounds::new(&self.context.observed_from, &self.context.observed_until)
                .is_some_and(|bounds| bounds.contains(&self.observed_at))
            && valid_key(&self.source)
            && self.observations.len() <= MAX_REQUEST_MEMORY_OBSERVATIONS
            && self.observations.iter().all(|row| {
                row.is_valid()
                    && row.fits_context(&self.context)
                    && row.source == self.source
                    && row.fits_database_capture(&database.database)
                    && canonical_time(&row.observed_at).is_ok_and(|observed| observed == at)
                    && row.key().is_ok_and(|key| keys.insert(key))
            })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum ExecutionGrantState {
    Waiting,
    Granted,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum RequestGrantAssociation {
    /// Native generations, request times and handles are consistent at observation; not a causal edge to waiters.
    GenerationChecked,
    MissingRequest,
    InsufficientEvidence,
    ChangedRequest,
}

pub use culprit_mssql_portable::reports::admission::GrantStatementRelationship;

/// Source-reported admission queue facts, local to this native read/resource. Unknown and NULL stay absent.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct ExecutionGrantQueue {
    pub identity: Option<NativeIdentity>,
    pub position: Option<String>,
    pub next_candidate: Option<bool>,
    pub small: Option<bool>,
}
impl ExecutionGrantQueue {
    pub fn is_valid(&self) -> bool {
        self.identity.as_ref().is_none_or(NativeIdentity::is_valid)
            && self.position.as_deref().is_none_or(valid_counter)
    }
}

/// Shared local-instance semaphore context from this grant row's acquisition interval. These values neither
/// describe database demand nor establish an atomic relationship with the request or other resource rows.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct ExecutionGrantResourceObservation {
    #[serde(deserialize_with = "Option::deserialize")]
    pub available_kibibytes: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub granted_kibibytes: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub grantee_count: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub waiter_count: Option<String>,
}

impl ExecutionGrantResourceObservation {
    pub fn is_valid(&self) -> bool {
        self.available_kibibytes
            .as_deref()
            .is_none_or(|value| value.parse::<i64>().is_ok_and(|parsed| parsed.to_string() == value))
            && [&self.granted_kibibytes, &self.grantee_count, &self.waiter_count]
                .into_iter()
                .flatten()
                .all(|value| valid_counter(value))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct ExecutionGrantObservation<Request> {
    pub source: String,
    /// Includes the native grant request discriminator. Mutable counter values never establish identity.
    pub identity: NativeIdentity,
    pub observed_at: String,
    pub state: ExecutionGrantState,
    pub request_association: RequestGrantAssociation,
    pub statement_relationship: GrantStatementRelationship,
    pub request: Option<Request>,
    /// None means native request/database ownership could not be established, not a database measurement of zero.
    pub scope: Option<MeasurementScope>,
    /// A source-local native time is not silently assigned a UTC offset.
    pub requested_without_offset: String,
    pub granted_without_offset: Option<String>,
    pub requested_kibibytes: Option<String>,
    pub required_kibibytes: Option<String>,
    pub granted_kibibytes: Option<String>,
    pub used_kibibytes: Option<String>,
    pub maximum_used_kibibytes: Option<String>,
    pub ideal_kibibytes: Option<String>,
    pub wait_ms: Option<String>,
    pub timeout_seconds: Option<String>,
    pub degree_of_parallelism: Option<String>,
    pub reserved_workers: Option<String>,
    pub used_workers: Option<String>,
    pub maximum_used_workers: Option<String>,
    /// Native resource identifiers, such as Resource Governor pools, are not cloud elastic-pool identities.
    pub resource: Option<NativeIdentity>,
    /// Nullable but required in the serialized contract. A missing acquisition never becomes zero capacity.
    #[serde(deserialize_with = "Option::deserialize")]
    pub resource_observation: Option<ExecutionGrantResourceObservation>,
    pub workload_group: Option<NativeIdentity>,
    /// Same-acquisition shared group totals, never a request allocation or attribution of historical rejections.
    #[serde(deserialize_with = "Option::deserialize")]
    pub workload_group_tempdb: Option<MssqlWorkloadGroupTempdbObservation>,
    pub queue: ExecutionGrantQueue,
    /// Exact native identifiers and other properties can remain useful when they are insufficient to prove a shared
    /// resource link. These source-owned properties do not establish portable units or causal relationships.
    pub native_properties: std::collections::BTreeMap<String, String>,
    pub available_columns: Vec<String>,
    pub native_null_columns: Vec<String>,
}

pub type NativeExecutionGrant = ExecutionGrantObservation<crate::activity::MssqlActivityPoint>;
pub type NativeRequestMemory = RequestMemorySnapshot<crate::activity::MssqlActivityPoint>;

impl<Request> ExecutionGrantObservation<Request> {
    /// A zero or unknown grant never establishes a reservation.
    fn positive_granted_kibibytes(&self) -> Option<u64> {
        self.granted_kibibytes.as_deref()?.parse::<u64>().ok().filter(|amount| *amount > 0)
    }

    pub(crate) fn has_positive_reservation(&self) -> bool {
        self.state == ExecutionGrantState::Granted && self.positive_granted_kibibytes().is_some()
    }

    /// Bind the held participant without reinterpreting a reservation's counters, scope or native identity.
    pub fn map_request<Bound>(self, bind: impl FnOnce(Request) -> Bound) -> ExecutionGrantObservation<Bound> {
        ExecutionGrantObservation {
            source: self.source,
            identity: self.identity,
            observed_at: self.observed_at,
            state: self.state,
            request_association: self.request_association,
            statement_relationship: self.statement_relationship,
            request: self.request.map(bind),
            scope: self.scope,
            requested_without_offset: self.requested_without_offset,
            granted_without_offset: self.granted_without_offset,
            requested_kibibytes: self.requested_kibibytes,
            required_kibibytes: self.required_kibibytes,
            granted_kibibytes: self.granted_kibibytes,
            used_kibibytes: self.used_kibibytes,
            maximum_used_kibibytes: self.maximum_used_kibibytes,
            ideal_kibibytes: self.ideal_kibibytes,
            wait_ms: self.wait_ms,
            timeout_seconds: self.timeout_seconds,
            degree_of_parallelism: self.degree_of_parallelism,
            reserved_workers: self.reserved_workers,
            used_workers: self.used_workers,
            maximum_used_workers: self.maximum_used_workers,
            resource: self.resource,
            resource_observation: self.resource_observation,
            workload_group: self.workload_group,
            workload_group_tempdb: self.workload_group_tempdb,
            queue: self.queue,
            native_properties: self.native_properties,
            available_columns: self.available_columns,
            native_null_columns: self.native_null_columns,
        }
    }
}

impl<Request: RequestObservation> ExecutionGrantObservation<Request> {
    /// The native relationship must explicitly cover the current statement. Generation authority
    /// alone identifies a participant, even when its activity row contains a SQL payload.
    fn observed_statement(&self) -> Option<&culprit_model::plan::DefinitionPayload> {
        if self.statement_relationship != GrantStatementRelationship::ObservedCurrentStatement {
            return None;
        }
        Some(self.request.as_ref()?.statement())
    }

    /// Source-checked request context, not proof that its current statement acquired the reservation.
    pub fn is_admission_participant(&self, database: &str) -> bool {
        self.is_valid()
            && self.request_association == RequestGrantAssociation::GenerationChecked
            && self.scope == Some(MeasurementScope::Database)
            && self.fits_database_capture(database)
            && self
                .request
                .as_ref()
                .is_some_and(|request| request.statement_identity().is_some_and(NativeIdentity::is_valid))
    }

    /// Same-read candidates, never blockers or a complete resource population. Caller owns the read context.
    pub fn shares_admission_resource(&self, other: &Self, database: &str) -> bool {
        self.request.as_ref().map(|request| request.key()) != other.request.as_ref().map(|request| request.key())
            && self.is_admission_participant(database)
            && other.is_admission_participant(database)
            && self.same_resource_point(other)
    }

    fn same_resource_point(&self, other: &Self) -> bool {
        self.source == other.source
            && self.resource.is_some()
            && self.resource == other.resource
            && canonical_time(&self.observed_at)
                .ok()
                .zip(canonical_time(&other.observed_at).ok())
                .is_some_and(|(first, later)| first == later)
    }

    /// Database captures retain unresolved native reservations without claiming them as database demand.
    pub fn fits_database_capture(&self, database: &str) -> bool {
        match self.scope {
            None => true,
            Some(MeasurementScope::Database) => self.request.as_ref().is_some_and(|request| {
                request.scope() == ActivityScopeBasis::RequestDatabase && request.fits_database(database)
            }),
            Some(_) => false,
        }
    }

    pub fn key(&self) -> Result<String> {
        serde_json::to_vec(&self.identity)
            .map(|value| digest(&value))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }
    pub fn is_valid(&self) -> bool {
        let mut columns = BTreeSet::new();
        let mut nulls = BTreeSet::new();
        let associated = self.request_association == RequestGrantAssociation::GenerationChecked;
        valid_key(&self.source)
            && self.identity.is_valid()
            && self.resource.as_ref().is_none_or(NativeIdentity::is_valid)
            && self.resource_observation.as_ref().is_none_or(|resource| self.resource.is_some() && resource.is_valid())
            && self.workload_group.as_ref().is_none_or(NativeIdentity::is_valid)
            && self.workload_group_tempdb.as_ref().is_none_or(|group| group.is_valid() && group.matches_grant(self))
            && self.queue.is_valid()
            && native_properties_valid(&self.native_properties)
            && self.observed_at.len() <= 64
            && canonical_time(&self.observed_at).is_ok()
            && valid_local_time(&self.requested_without_offset)
            && self.granted_without_offset.as_deref().is_none_or(valid_local_time)
            && (self.state == ExecutionGrantState::Granted) == self.granted_without_offset.is_some()
            && associated == self.request.is_some()
            && associated == self.scope.is_some()
            && self.scope != Some(MeasurementScope::Unknown)
            && self.request.as_ref().is_none_or(|request| {
                request.is_valid()
                    && request.key().request.is_some()
                    && (self.scope != Some(MeasurementScope::Database)
                        || request.scope() == ActivityScopeBasis::RequestDatabase)
            })
            && (self.statement_relationship != GrantStatementRelationship::ObservedCurrentStatement || associated)
            && [
                &self.requested_kibibytes,
                &self.required_kibibytes,
                &self.granted_kibibytes,
                &self.used_kibibytes,
                &self.maximum_used_kibibytes,
                &self.ideal_kibibytes,
                &self.wait_ms,
                &self.timeout_seconds,
                &self.degree_of_parallelism,
                &self.reserved_workers,
                &self.used_workers,
                &self.maximum_used_workers,
            ]
            .into_iter()
            .flatten()
            .all(|value| valid_counter(value))
            && self.available_columns.len() <= 64
            && self.available_columns.iter().all(|name| valid_key(name) && columns.insert(name))
            && self.native_null_columns.len() <= self.available_columns.len()
            && self.native_null_columns.iter().all(|name| columns.contains(name) && nulls.insert(name))
    }
    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        if let Some(request) = &mut self.request {
            request.redact_for_grammar(grammar);
        }
    }

    /// Every output follow-up has its own point clock and database boundary, even when the
    /// optional workload-group observation was unavailable.
    pub fn fits_output_read(&self, execution: &NativeReadContext, target: &CollectionTarget) -> bool {
        execution.target.engine() == crate::ID
            && execution.has_qualified_local_owner()
            && execution.database_writable.is_some()
            && execution.target.same_resource(target)
            && target.database().is_some_and(|database| self.fits_database_capture(&database.database))
            && ObservationBounds::new(&execution.observed_from, &execution.observed_until)
                .is_some_and(|bounds| bounds.contains(&self.observed_at))
            && self.fits_context(execution)
    }

    pub fn fits_context(&self, context: &NativeReadContext) -> bool {
        self.workload_group_tempdb.as_ref().is_none_or(|group| {
            group.matches_context(context)
                && context.target.database().is_some_and(|database| self.fits_database_capture(&database.database))
                && ObservationBounds::new(&context.observed_from, &context.observed_until)
                    .is_some_and(|bounds| bounds.contains(&self.observed_at))
        })
    }
}
