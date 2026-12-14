//! One native read qualifies execution-reservation participants and their observed memory mechanisms.
use std::collections::BTreeSet;

use culprit_model::{
    ActivityKey, Error, MaintenanceKind, NativeIdentity, Result, SharedResourceKind, SourceOutcome,
    plan::DefinitionPayload,
    reports::memory_participants::MemoryParticipantMechanism,
    t,
    time::{ObservationBounds, canonical_time},
    waits::WaitMechanism,
};
use culprit_protocol::{
    NativeReadContext, SourcePartition,
    activity::{ActivityIndex, ActivityLock, NativeSessionDetails, RequestPoint},
    maintenance::MaintenanceClassification,
};

use super::{ExecutionGrantObservation, ExecutionGrantState, MAX_REQUEST_MEMORY_OBSERVATIONS};
use crate::request_work::participant::RequestObservation;

pub struct Participant<'a, Request> {
    observation: &'a ExecutionGrantObservation<Request>,
    key: String,
    resource: Option<&'a NativeIdentity>,
    mechanism: Option<MemoryParticipantMechanism>,
    index_rebuild: bool,
    qualified_request: Option<&'a ActivityKey>,
    shared_admission_scope: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionShortfall {
    RequiredAndRequested,
    Requested,
}

pub struct AdmissionRelation<'a> {
    pub shortfall: AdmissionShortfall,
    pub available: &'a str,
    pub required: &'a str,
    pub requested: &'a str,
}

impl<'a, Request> Participant<'a, Request> {
    pub fn observation(&self) -> &'a ExecutionGrantObservation<Request> {
        self.observation
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn request(&self) -> Option<&'a Request> {
        self.qualified_request.and(self.observation.request.as_ref())
    }

    pub fn current_statement(&self) -> Option<&'a DefinitionPayload>
    where
        Request: RequestObservation,
    {
        self.qualified_request?;
        self.observation.observed_statement()
    }

    pub fn mechanism(&self) -> Option<MemoryParticipantMechanism> {
        self.mechanism
    }

    pub(super) fn index_rebuild(&self) -> bool {
        self.index_rebuild
    }

    pub fn resource(&self) -> Option<&'a NativeIdentity> {
        self.resource
    }

    pub fn qualified_request(&self) -> Option<&'a ActivityKey> {
        self.qualified_request
    }

    pub fn has_shared_admission_scope(&self) -> bool {
        self.shared_admission_scope
    }

    pub fn admission_relation(&self) -> Option<AdmissionRelation<'a>> {
        self.qualified_request?;
        self.resource?;
        if !self.shared_admission_scope {
            return None;
        }
        let observation = self.observation;
        if observation.state != ExecutionGrantState::Waiting || observation.queue.next_candidate != Some(true) {
            return None;
        }
        if observation.positive_granted_kibibytes().is_some() {
            return None;
        }
        let available = observation.resource_observation.as_ref()?.available_kibibytes.as_deref()?;
        let required = observation.required_kibibytes.as_deref()?;
        let requested = observation.requested_kibibytes.as_deref()?;
        let available_value = i128::from(available.parse::<i64>().ok()?);
        let required_value = i128::from(required.parse::<u64>().ok()?);
        let requested_value = i128::from(requested.parse::<u64>().ok()?);
        if required_value == 0 || requested_value < required_value {
            return None;
        }
        let shortfall = if available_value < required_value {
            AdmissionShortfall::RequiredAndRequested
        } else if available_value < requested_value {
            AdmissionShortfall::Requested
        } else {
            return None;
        };
        Some(AdmissionRelation { shortfall, available, required, requested })
    }
}

pub fn has_shared_admission_scope(context: &NativeReadContext) -> bool {
    context.has_qualified_local_owner()
        && matches!(&context.partition, SourcePartition::InstanceLocal { member: Some(member), .. }
            if member.kind == SharedResourceKind::Instance)
}

pub(crate) fn qualified_participants<'a, N: NativeSessionDetails, L: ActivityLock>(
    context: &NativeReadContext,
    observations: &[&'a ExecutionGrantObservation<RequestPoint<N, L>>],
    source: Option<&SourceOutcome>,
) -> Result<Vec<Participant<'a, RequestPoint<N, L>>>> {
    let Some(database) = context.target.database() else { return Err(invalid()) };
    if !context.is_valid()
        || context.target.engine() != crate::ID
        || !matches!(context.partition, SourcePartition::InstanceLocal { .. })
        || observations.len() > MAX_REQUEST_MEMORY_OBSERVATIONS
        || !culprit_model::coverage::consistent_source(source, observations.iter().map(|row| row.source.as_str()))
    {
        return Err(invalid());
    }
    let index = ActivityIndex::with_authority(observations.iter().filter_map(|row| row.request.as_ref()), |row| {
        row.has_established_session()
    })?;
    let mut keys = BTreeSet::new();
    let bounds = ObservationBounds::new(&context.observed_from, &context.observed_until).ok_or_else(invalid)?;
    let mut point = None;
    let shared_admission_scope = has_shared_admission_scope(context);
    observations
        .iter()
        .map(|observation| {
            let at = canonical_time(&observation.observed_at).map_err(|_| invalid())?;
            if !observation.is_valid()
                || !observation.fits_context(context)
                || !observation.fits_database_capture(&database.database)
                || !bounds.contains(&observation.observed_at)
                || point.as_ref().is_some_and(|previous| previous != &at)
            {
                return Err(invalid());
            }
            point = Some(at);
            let key = observation.key()?;
            if !keys.insert(key.clone()) {
                return Err(invalid());
            }
            let qualified_request = observation
                .request
                .as_ref()
                .filter(|request| {
                    context.has_qualified_local_owner()
                        && observation.is_admission_participant(&database.database)
                        && index.has_session_generation_authority(&request.key().session)
                })
                .map(|request| request.key());
            let resource = qualified_request.and(observation.resource.as_ref());
            let request = qualified_request.and(observation.request.as_ref());
            let mechanism = request.and_then(|request| observed_mechanism(observation, request));
            let index_rebuild = shared_admission_scope
                && resource.is_some()
                && mechanism.is_none()
                && request.is_some_and(|request| {
                    MaintenanceClassification::from_activity(request)
                        == MaintenanceClassification::Maintenance { kind: MaintenanceKind::IndexRebuild }
                });
            Ok(Participant {
                observation,
                key,
                resource,
                mechanism,
                index_rebuild,
                qualified_request,
                shared_admission_scope,
            })
        })
        .collect()
}

fn observed_mechanism<N, L>(
    observation: &ExecutionGrantObservation<RequestPoint<N, L>>,
    request: &RequestPoint<N, L>,
) -> Option<MemoryParticipantMechanism> {
    if !observation.has_positive_reservation() {
        return None;
    }
    let native_wait = request.wait.as_ref()?.native_type.as_deref()?;
    (crate::activity::waits::mechanism(native_wait) == Some(WaitMechanism::ClientResultOutput))
        .then_some(MemoryParticipantMechanism::ReservationDuringClientOutputWait)
}

pub(super) fn invalid() -> Error {
    Error::invalid(t!("view.request_memory.invalid_capture"))
}
