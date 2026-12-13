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
#[derive(culprit_model::EngineOwners)]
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

    pub(crate) fn redact_for_grammar(&mut self, grammar: &culprit_model::dialect::grammar::GrammarProfile) {
        self.focus.original.redact_for_grammar(grammar);
    }
}
