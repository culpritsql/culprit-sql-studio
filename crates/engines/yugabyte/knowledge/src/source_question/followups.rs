//! When YugabyteDB's question is due, and what justifies it.
use super::{YugabytePrerequisite, YugabyteQuestion};
use crate::{
    diagnostic_incident::YugabyteDiagnosticIncident,
    evidence::{YugabyteFact, ysql_operational_source},
    long_waits::{LONG_WAITS_SOURCE, LongWait},
    node_work::{NodeTrouble, NodeWorkRequest},
};
use culprit_model::{ObservationBounds, Result, i18n::Message, native_counters::NativeCounterSet};
use culprit_protocol::{
    CollectionTarget, DiagnosticEvidenceRef, DiagnosticOriginalRow, ExportedRecord, NativeReadContext, SourcePartition,
    TelemetryStream,
    activity::ActivityRequestFocus,
    own_cached_statements::StatementRow,
    own_followups::{
        CauseQuestions, FollowupCapture, FollowupCause, FollowupHost, FollowupIncident, FollowupRecord, Nomination,
        OwnFollowups, RecordedProof, ShowsIncident, StartsFrom,
    },
    own_rows::{Lends, SharedBody, StoredRow},
    source_read::FollowupOrigin,
};
use culprit_yugabyte_portable::reports::TerminationReason;

/// What the row that opened the incident says about its node, read again as the incident read it.
fn shown_by<Host, Read>(context: &NativeReadContext, record: &Host::Record) -> Option<NodeWorkRequest>
where
    Host: FollowupHost<Fact: Lends<YugabyteFact<Read>>, Record: StatementRow<Row: StoredRow>>,
    Read: 'static,
{
    if let Some(YugabyteFact::Termination(ended)) = record.own_fact().and_then(|fact| fact.lend()) {
        return NodeWorkRequest::of_end(ended);
    }
    let row = record.measured()?;
    let SharedBody::Counters(point) = row.shared_body()? else { return None };
    NodeWorkRequest::of_row(context, row.sample().source.as_str(), point)
}

/// Whether the node is asked about this incident. A process that crashed had its own fault.
fn is_asked(incident: &YugabyteDiagnosticIncident) -> bool {
    match incident {
        YugabyteDiagnosticIncident::YsqlStorageWait(_) => true,
        YugabyteDiagnosticIncident::YsqlTermination(ended) => ended.reason == TerminationReason::Sigkill,
        YugabyteDiagnosticIncident::YsqlLockWait(_)
        | YugabyteDiagnosticIncident::TserverMemoryLimit(_)
        | YugabyteDiagnosticIncident::TempFileLimit(_) => false,
    }
}

impl NodeWorkRequest {
    /// About the storage that a wait shows, if the row is one of those. The operational read is about the whole database, and
    /// its receipt says which node answered.
    pub(super) fn of_row(context: &NativeReadContext, source: &str, point: &NativeCounterSet) -> Option<Self> {
        let SourcePartition::InstanceLocal { member: Some(member), .. } = &context.partition else { return None };
        if source != LONG_WAITS_SOURCE {
            return None;
        }
        let clock = ObservationBounds::new(&context.observed_from, &context.observed_until)?;
        let node = ysql_operational_source(&member.native.id);
        let wait = LongWait::from_counters(&context.target, &SourcePartition::Target, &node, clock, point)?;
        Self::of_wait(&wait)
    }

    pub(super) fn is_about(&self, incident: &YugabyteDiagnosticIncident) -> bool {
        match (incident, &self.trouble) {
            (YugabyteDiagnosticIncident::YsqlStorageWait(slow), NodeTrouble::SlowStorage { .. }) => {
                slow.node == self.node
            }
            (YugabyteDiagnosticIncident::YsqlTermination(ended), NodeTrouble::KilledProcess { .. }) => {
                is_asked(incident) && ended.node == self.node && ended.ended_at.as_str() == self.until
            }
            _ => false,
        }
    }
}

impl<Host, Read> OwnFollowups<Host> for YugabyteFact<Read>
where
    Host: FollowupHost<
            Fact: Lends<Self>,
            Record: StatementRow<Row: StoredRow>,
            Incident: ShowsIncident<YugabyteDiagnosticIncident>,
        >,
    Read: 'static,
{
    type Proof = YugabytePrerequisite;

    fn questions_about(_: &FollowupCause<'_>) -> CauseQuestions<YugabyteQuestion> {
        CauseQuestions::NoQuestion
    }

    /// The incident doesn't say in which minutes it happened. Its row does.
    fn nominate(_: YugabyteQuestion, _: &Host::Incident) -> Option<Self::Proof> {
        None
    }

    fn origin(question: YugabyteQuestion, incident: &Host::Incident) -> Option<FollowupOrigin<'_>> {
        match question {
            YugabyteQuestion::NodeWork => is_asked(incident.own_incident()?).then_some(FollowupOrigin::First),
        }
    }

    fn from_input(
        question: YugabyteQuestion,
        _: FollowupOrigin<'_>,
        incident: &Host::Incident,
        source: &Host::Capture,
        (basis, exported): (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<Nomination<Self::Proof>>> {
        let YugabyteQuestion::NodeWork = question;
        let context = source.read_context()?;
        let request = shown_by::<Host, Read>(&context, &exported.record);
        let request = request.filter(|request| incident.own_incident().is_some_and(|own| request.is_about(own)));
        Ok(request.map(|request| Nomination {
            basis: basis.clone(),
            target: context.target,
            proof: YugabytePrerequisite::NodeInTrouble { request: Box::new(request) },
        }))
    }

    fn from_asked(
        _: YugabyteQuestion,
        _: &Host::Incident,
        _: &ActivityRequestFocus<Host::Activity>,
    ) -> Result<Option<Nomination<Self::Proof>>> {
        Ok(None)
    }

    fn asked(proof: &Self::Proof) -> YugabyteQuestion {
        proof.question()
    }

    fn matches_original(
        proof: &Self::Proof,
        (_, target): (&DiagnosticEvidenceRef, &CollectionTarget),
        source: &Host::Capture,
        record: &Host::Record,
    ) -> bool {
        source
            .read_context()
            .is_ok_and(|context| proof.is_the_request_of(shown_by::<Host, Read>(&context, record), &context, target))
    }

    fn matches_input(
        _: &Self::Proof,
        _: (&DiagnosticEvidenceRef, &Host::Capture, &Host::Record),
        _: &Host::Capture,
        _: &[DiagnosticOriginalRow<'_, Host::Record>],
    ) -> bool {
        false
    }

    fn nominated_by(_: &Self::Proof, _: &Host::Capture, _: &DiagnosticOriginalRow<'_, Host::Record>) -> bool {
        false
    }

    fn fits_incident(proof: &Self::Proof, basis: &DiagnosticEvidenceRef, incident: &Host::Incident) -> bool {
        proof.opens(incident.own_incident(), basis, incident.first())
    }

    fn matches_scope(_: &Self::Proof, _: &Host::Fact) -> bool {
        false
    }

    fn keeps(_: &Self::Proof, _: &Host::Record) -> bool {
        true
    }
}

impl YugabytePrerequisite {
    /// Whether the original row, which was read in this context, still shows the same.
    pub(super) fn is_the_request_of(
        &self,
        shown: Option<NodeWorkRequest>,
        context: &NativeReadContext,
        target: &CollectionTarget,
    ) -> bool {
        context.target == *target && shown.as_ref() == Some(self.node_work())
    }

    /// Whether this incident began with this row and is about the same trouble.
    pub(super) fn opens(
        &self,
        incident: Option<&YugabyteDiagnosticIncident>,
        basis: &DiagnosticEvidenceRef,
        first: &DiagnosticEvidenceRef,
    ) -> bool {
        basis == first && incident.is_some_and(|own| self.node_work().is_about(own))
    }

    /// Whether this row can show that in this database.
    pub(super) fn is_shown_by(&self, basis: &DiagnosticEvidenceRef, target: &CollectionTarget) -> bool {
        self.node_work().is_valid()
            && basis.is_for_stream(TelemetryStream::OperationalSamples)
            && target.engine() == crate::ID
            && target.database().is_some()
    }
}

impl<Host: FollowupHost> RecordedProof<Host> for YugabytePrerequisite {
    fn justifies(&self, basis: &DiagnosticEvidenceRef, target: &CollectionTarget) -> bool {
        self.is_shown_by(basis, target)
    }

    fn starts_from(&self) -> StartsFrom {
        StartsFrom::First
    }

    fn request(&self) -> Option<&ActivityRequestFocus<Host::Activity>> {
        None
    }

    fn output_wait(&self) -> Option<&ActivityRequestFocus<Host::Activity>> {
        None
    }

    fn references(&self) -> Vec<&DiagnosticEvidenceRef> {
        Vec::new()
    }

    fn observation(&self) -> Option<&DiagnosticEvidenceRef> {
        None
    }

    fn selects_rows(&self) -> bool {
        false
    }

    fn history(&self) -> Vec<Message> {
        Vec::new()
    }
}
