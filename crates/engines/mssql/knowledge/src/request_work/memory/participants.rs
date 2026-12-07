//! One native read qualifies execution-reservation participants and their observed memory mechanisms.
use std::collections::BTreeSet;

use culprit_model::{
    ActivityKey, Error, NativeIdentity, Result, SharedResourceKind, SourceOutcome,
    plan::DefinitionPayload,
    t,
    time::{ObservationBounds, canonical_time},
    waits::WaitMechanism,
};
use culprit_protocol::{
    NativeReadContext, SourcePartition,
    activity::{ActivityFrameParticipant, ActivityIndex},
};

use super::{
    ExecutionGrantObservation, ExecutionGrantState, GrantStatementRelationship, MAX_REQUEST_MEMORY_OBSERVATIONS,
};
use crate::request_work::participant::RequestObservation;

/// Observed mechanism pairing a positive reservation with a coordinator client-output wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservationMechanism {
    DuringClientOutputWait,
}

pub struct Participant<'a, Request> {
    observation: &'a ExecutionGrantObservation<Request>,
    key: String,
    resource: Option<&'a NativeIdentity>,
    mechanism: Option<ReservationMechanism>,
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
        if self.observation.statement_relationship != GrantStatementRelationship::ObservedCurrentStatement {
            return None;
        }
        Some(self.request()?.statement())
    }

    pub fn mechanism(&self) -> Option<ReservationMechanism> {
        self.mechanism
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
        if observation
            .granted_kibibytes
            .as_deref()
            .is_some_and(|value| value.parse::<u64>().is_ok_and(|value| value > 0))
        {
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

fn has_mssql_session_generation_authority(request: &(impl RequestObservation + ?Sized)) -> bool {
    use crate::request_work::participant::MssqlSessionContextRef;
    use culprit_model::identity::SessionLifecycle;
    use culprit_protocol::activity::NativeSessionDetails as _;

    let key = request.key();
    if !key.is_valid() {
        return false;
    }
    match request.mssql_session_context() {
        MssqlSessionContextRef::Absent { lifecycle } => {
            !matches!(lifecycle, Some(SessionLifecycle::PoolResetPrelogin | SessionLifecycle::Connecting))
                && culprit_mssql_portable::is_established_login_time(&key.session.generation)
        }
        MssqlSessionContextRef::Native { lifecycle, details } => {
            !matches!(lifecycle, SessionLifecycle::PoolResetPrelogin | SessionLifecycle::Connecting)
                && details.has_established_generation(key)
        }
        MssqlSessionContextRef::ForeignEngine => false,
    }
}

pub fn qualified_participants<'a, Request: RequestObservation + ActivityFrameParticipant>(
    context: &NativeReadContext,
    observations: &[&'a ExecutionGrantObservation<Request>],
    source: Option<&SourceOutcome>,
    native_wait_type: impl Fn(&Request) -> Option<&str>,
) -> Result<Vec<Participant<'a, Request>>> {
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
        has_mssql_session_generation_authority(row)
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
            let mechanism = qualified_request.and_then(|_| observed_mechanism(observation, &native_wait_type));
            Ok(Participant { observation, key, resource, mechanism, qualified_request, shared_admission_scope })
        })
        .collect()
}

fn observed_mechanism<Request>(
    observation: &ExecutionGrantObservation<Request>,
    native_wait_type: &impl Fn(&Request) -> Option<&str>,
) -> Option<ReservationMechanism> {
    if observation.state != ExecutionGrantState::Granted
        || !observation
            .granted_kibibytes
            .as_deref()
            .is_some_and(|value| value.parse::<u64>().is_ok_and(|granted| granted > 0))
    {
        return None;
    }
    let native_wait = native_wait_type(observation.request.as_ref()?)?;
    (crate::activity::waits::mechanism(native_wait) == Some(WaitMechanism::ClientResultOutput))
        .then_some(ReservationMechanism::DuringClientOutputWait)
}

fn invalid() -> Error {
    Error::invalid(t!("view.request_memory.invalid_capture"))
}
