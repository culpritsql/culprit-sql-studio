//! Native boxed secondary redo request points, never an Azure/Hyperscale role inference.
use super::{
    ActivityRequestFocus, BlockingRequestState, CollectionDescription, Deserialize, FocusedRequestBinding,
    FocusedRequestMembership, NativeReadContext, ObservationBounds, RecoveryReaderEvidence, RecoveryReaderRole, Result,
    Serialize, SourceReadFocus, TS, TelemetryRecord, dedup_readers, into_recovery_source_read,
    recovery_envelope_bounds, recovery_fits_source, recovery_point_key,
};
use crate::telemetry::ReadableSecondaryRecoveryAnswer;
pub use culprit_mssql::replication::recovery::{MssqlRecoveryEndpoint, MssqlRedoRequest};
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
                (first.reader_is_native_blocker(&self.focus.original.key.session)
                    && last.reader_is_native_blocker(&self.focus.original.key.session))
                .then(|| RecoveryReaderEvidence {
                    session: last.reader_session.as_ref().unwrap().clone(),
                    observed_from: before.observed_at.clone(),
                    observed_until: after.observed_at.clone(),
                    role: RecoveryReaderRole::NativeRedoBlocker,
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
