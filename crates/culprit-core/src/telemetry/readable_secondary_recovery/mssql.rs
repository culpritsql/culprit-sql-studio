//! Native boxed secondary redo request points, never an Azure/Hyperscale role inference.
use super::{
    ActivityRequestFocus, BlockingRequestState, CollectionDescription, Deserialize, FocusedRequestBinding,
    FocusedRequestMembership, NativeReadContext, ObservationBounds, RecoveryReaderEvidence, RecoveryReaderRole, Result,
    Serialize, SourceReadFocus, TS, TelemetryRecord, into_recovery_source_read, recovery_envelope_bounds,
    recovery_fits_source, recovery_point_key,
};
use crate::telemetry::ReadableSecondaryRecoveryAnswer;
use culprit_mssql::replication::recovery::RecoveryEndpoints;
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
        self.endpoints().is_some()
    }

    fn endpoints(&self) -> Option<RecoveryEndpoints<'_>> {
        let (_, observed) = recovery_envelope_bounds(
            &self.context,
            &self.focus,
            &self.observed_at,
            &self.checked_until,
            self.binding,
            self.membership,
            self.request_end,
        )?;
        RecoveryEndpoints::bind(
            &self.context.target,
            &self.focus.statement_identity,
            observed,
            &ObservationBounds::new(&self.observed_at, &self.checked_until)?,
            self.before.as_deref(),
            self.after.as_deref(),
        )
    }

    /// Native identity/edge witnesses at both endpoints; this does not claim uninterrupted ownership between them.
    pub fn native_blocking_readers(&self) -> Vec<RecoveryReaderEvidence> {
        let session = &self.focus.original.key.session;
        let Some((from, until)) =
            self.endpoints().and_then(|pair| pair.native_blocking_window(session, self.request_end))
        else {
            return vec![];
        };
        vec![RecoveryReaderEvidence {
            session: session.clone(),
            observed_from: from.into(),
            observed_until: until.into(),
            role: RecoveryReaderRole::NativeRedoBlocker,
        }]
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

#[cfg(test)]
mod tests {
    use crate::ObservationBody;
    use crate::evidence::test_support::{ReadableSecondaryCase, readable_secondary_answer};
    use crate::facts::{EngineFact, MssqlFact};

    #[test]
    fn one_original_reader_requires_a_matching_task_generation_inside_both_replica_checks() {
        let (_, row) = readable_secondary_answer(ReadableSecondaryCase::MssqlRedo);
        let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ReadableSecondaryRecovery(mut point))) =
            row.unwrap().body
        else {
            panic!("expected SQL Server recovery point")
        };
        let readers = point.native_blocking_readers();
        assert_eq!(readers.len(), 1);
        assert_eq!(readers[0].session, point.focus.original.key.session);
        assert_eq!(readers[0].observed_from, point.before.as_ref().unwrap().observed_at);
        assert_eq!(readers[0].observed_until, point.after.as_ref().unwrap().observed_at);

        for endpoint in [&mut point.before, &mut point.after] {
            let requests = &mut endpoint.as_mut().unwrap().requests;
            let mut other = requests[0].clone();
            other.request_id += 1;
            requests.push(other);
        }
        assert_eq!(point.native_blocking_readers(), readers);
        for request in &mut point.after.as_mut().unwrap().requests {
            request.session_generation_without_offset = "2020-01-01T01:00:00.0070000".into();
        }
        assert!(point.is_valid());
        assert!(point.native_blocking_readers().is_empty());

        point.before.as_mut().unwrap().replica_observed_at = "2020-01-01T12:00:02.49Z".into();
        assert!(!point.is_valid());
    }
}
