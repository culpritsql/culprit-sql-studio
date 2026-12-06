//! Native boxed secondary redo request points, never an Azure/Hyperscale role inference.
use super::{
    ActivityRequestFocus, BTreeSet, BlockingRequestState, CollectionDescription, Deserialize, FocusedRequestBinding,
    FocusedRequestMembership, NativeActivityIdentity, NativeReadContext, ObservationBounds, RecoveryReaderEvidence,
    RecoveryReaderRole, Result, Serialize, SourceReadFocus, TS, TelemetryRecord, bounded_name, dedup_readers,
    into_recovery_source_read, native_number, recovery_envelope_bounds, recovery_fits_source, recovery_point_key,
};
use crate::telemetry::{AvailabilityReplicaSample, ReadableSecondaryRecoveryAnswer, ReplicationFact};
use culprit_protocol::{MAX_BLOCKING_PARTICIPANTS, canonical_time};
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct MssqlRedoRequest {
    pub session_id: u32,
    pub request_id: u32,
    pub session_generation_without_offset: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub started_without_offset: Option<String>,
    pub command: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub wait_type: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub wait_ms: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub wait_resource: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub blocking_session_id: Option<i32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub reader_session: Option<NativeActivityIdentity>,
}
impl MssqlRedoRequest {
    fn is_valid(&self) -> bool {
        (1..=i16::MAX as u32).contains(&self.session_id)
            && self.request_id <= i32::MAX as u32
            && culprit_mssql::replication::samples::local_time(&self.session_generation_without_offset)
            && self.started_without_offset.as_deref().is_none_or(culprit_mssql::replication::samples::local_time)
            && matches!(self.command.as_str(), "DB STARTUP" | "PARALLEL REDO TASK" | "PARALLEL REDO HELP TASK")
            && self.wait_type.as_deref().is_none_or(|value| bounded_name(value, 128))
            && self
                .wait_resource
                .as_deref()
                .is_none_or(|value| value.len() <= 1024 && !value.chars().any(char::is_control))
            && self.wait_ms.as_deref().is_none_or(|value| native_number(value, false))
            && self.reader_session.as_ref().is_none_or(|reader| {
                reader.is_valid()
                    && self.blocking_session_id.map(|id| id.to_string()).as_deref() == Some(reader.id.as_str())
            })
    }
    pub fn reader_is_native_blocker(&self, original: &ActivityRequestFocus) -> bool {
        self.is_valid()
            && self.started_without_offset.is_some()
            && self.wait_type.as_deref() == Some("LCK_M_SCH_M")
            && self.reader_session.as_ref() == Some(&original.original.key.session)
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct MssqlRecoveryEndpoint {
    pub observed_at: String,
    pub replica_observed_at: String,
    pub database_id: u32,
    pub replica: Box<AvailabilityReplicaSample>,
    pub requests: Vec<MssqlRedoRequest>,
    pub requests_limited: bool,
}
impl MssqlRecoveryEndpoint {
    pub fn is_valid(&self) -> bool {
        canonical_time(&self.observed_at).is_ok()
            && ObservationBounds::new(&self.replica_observed_at, &self.observed_at).is_some()
            && self.database_id > 0
            && ReplicationFact::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::AvailabilityGroup(
                self.replica.clone(),
            )))
            .is_valid()
            && self.replica.is_local == Some(true)
            && self.replica.database_id == Some(self.database_id)
            && self.replica.progress.is_primary == Some(false)
            && self.replica.replica.as_ref().is_some_and(|replica| replica.state_observed && replica.role == Some(2))
            && self.requests.len() <= MAX_BLOCKING_PARTICIPANTS as usize
            && self.requests.iter().all(MssqlRedoRequest::is_valid)
            && self
                .requests
                .iter()
                .map(|row| (row.session_id, row.request_id, &row.started_without_offset))
                .collect::<BTreeSet<_>>()
                .len()
                == self.requests.len()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct MssqlReadableSecondaryRecoveryPoint {
    pub context: NativeReadContext,
    pub focus: Box<ActivityRequestFocus>,
    pub observed_at: String,
    pub checked_until: String,
    pub binding: FocusedRequestBinding,
    pub membership: FocusedRequestMembership,
    pub request_end: BlockingRequestState,
    #[serde(deserialize_with = "Option::deserialize")]
    pub before: Option<Box<MssqlRecoveryEndpoint>>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub after: Option<Box<MssqlRecoveryEndpoint>>,
}

impl MssqlReadableSecondaryRecoveryPoint {
    pub fn matches_answer(&self, answer: &ReadableSecondaryRecoveryAnswer) -> bool {
        answer.matches_point_fields(self.is_valid(), &self.context, &self.focus, self.key())
    }

    pub fn is_valid(&self) -> bool {
        let Some((bounds, observed)) = recovery_envelope_bounds(
            &self.context,
            &self.focus,
            &self.observed_at,
            &self.checked_until,
            self.binding,
            self.membership,
            self.request_end,
        ) else {
            return false;
        };
        self.context.target.engine() == crate::engine_ids::MSSQL
            && (self.before.is_some() == self.after.is_some() && observed == self.before.is_some())
            && self.before.iter().chain(&self.after).all(|endpoint| {
                endpoint.is_valid()
                    && self.focus.statement_identity.qualifiers.get("database_id")
                        == Some(&endpoint.database_id.to_string())
                    && bounds.contains(&endpoint.replica_observed_at)
                    && ObservationBounds::new(&self.observed_at, &endpoint.replica_observed_at).is_some()
                    && bounds.contains(&endpoint.observed_at)
                    && ObservationBounds::new(&self.observed_at, &endpoint.observed_at).is_some()
                    && ObservationBounds::new(&endpoint.observed_at, &self.checked_until).is_some()
            })
            && self.before.as_ref().zip(self.after.as_ref()).is_none_or(|(a, b)| {
                a.database_id == b.database_id
                    && a.replica.group_id == b.replica.group_id
                    && a.replica.group_database_id == b.replica.group_database_id
                    && a.replica.replica_id == b.replica.replica_id
                    && ObservationBounds::new(&a.observed_at, &b.observed_at).is_some()
            })
    }

    /// Native identity/edge witnesses at both endpoints; this does not claim uninterrupted ownership between them.
    pub fn native_blocking_readers(&self) -> Vec<RecoveryReaderEvidence> {
        if !self.is_valid() || self.request_end != BlockingRequestState::SameStatement {
            return vec![];
        }
        let (Some(before), Some(after)) = (&self.before, &self.after) else {
            return vec![];
        };
        if before.requests_limited || after.requests_limited {
            return vec![];
        }
        let readers = before
            .requests
            .iter()
            .filter_map(|first| {
                let last = after.requests.iter().find(|last| {
                    last.session_id == first.session_id
                        && last.session_generation_without_offset == first.session_generation_without_offset
                        && last.request_id == first.request_id
                        && first.started_without_offset.is_some()
                        && first.started_without_offset == last.started_without_offset
                })?;
                (first.reader_is_native_blocker(&self.focus) && last.reader_is_native_blocker(&self.focus)).then(|| {
                    RecoveryReaderEvidence {
                        session: last.reader_session.as_ref().unwrap().clone(),
                        observed_from: before.observed_at.clone(),
                        observed_until: after.observed_at.clone(),
                        role: RecoveryReaderRole::NativeRedoBlocker,
                    }
                })
            })
            .collect();
        dedup_readers(readers)
    }

    pub fn key(&self) -> Result<String> {
        recovery_point_key(self.is_valid(), &self.context, &self.focus, &self.observed_at)
    }

    pub fn fits_source(&self, source: &CollectionDescription) -> bool {
        recovery_fits_source(self.is_valid(), &self.context, source)
    }

    pub fn into_source_read(self, focus: &SourceReadFocus) -> Result<(CollectionDescription, TelemetryRecord)> {
        let valid = self.is_valid();
        let context = self.context.clone();
        let point_focus = self.focus.clone();
        let key = self.key();
        into_recovery_source_read(
            valid,
            &context,
            &point_focus,
            focus,
            key,
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::ReadableSecondaryRecovery(Box::new(self))),
        )
    }

    pub(crate) fn redact_for_grammar(&mut self, grammar: &crate::dialect::GrammarProfile) {
        self.focus.original.redact_for_grammar(grammar);
    }
}
