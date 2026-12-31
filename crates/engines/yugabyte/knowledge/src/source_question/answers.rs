//! What YugabyteDB's question finds, and what an incident says about it.
use super::{YugabyteAnswer, YugabytePrerequisite, YugabyteQuestion};
use crate::{
    diagnostic_incident::YugabyteDiagnosticIncident, evidence::YugabyteFact, node_work::NodeWorkAnswer, row::invalid,
};
use culprit_model::{Result, locate_error};
use culprit_protocol::{
    DiagnosticEvidenceRef, ExportedRecord,
    derived_diagnosis::explanation::IncidentExplanation,
    own_cached_statements::StatementRow,
    own_explanations::{ExplainsAnswers, Reopened, ReportHost},
    own_followups::{FollowupHost, FreshRead, Nomination, OwnAnswers, ShowsIncident, VerifiedRead},
    own_rows::{Lends, StoredRow},
};

impl<Host, Read> OwnAnswers<Host> for YugabyteFact<Read>
where
    Host: FollowupHost<
            Fact: Lends<Self>,
            Record: StatementRow<Row: StoredRow>,
            Incident: ShowsIncident<YugabyteDiagnosticIncident>,
        >,
    Read: 'static,
{
    type Answer = YugabyteAnswer;

    fn answer(
        question: YugabyteQuestion,
        proof: &YugabytePrerequisite,
        read: FreshRead<'_, Host>,
    ) -> Result<YugabyteAnswer> {
        let answer = match question {
            YugabyteQuestion::NodeWork => Self::node_work_in(read.read).map(YugabyteAnswer::from)?,
        };
        let is_asked = <Self as OwnAnswers<Host>>::matches_participant(&answer, proof);
        is_asked.then_some(answer).ok_or_else(|| locate_error!(invalid()))
    }

    fn answered(answer: &YugabyteAnswer) -> YugabyteQuestion {
        answer.question()
    }

    fn matches_participant(answer: &YugabyteAnswer, proof: &YugabytePrerequisite) -> bool {
        answer.belongs_to(proof)
    }

    fn verify_reopened(
        YugabyteAnswer::NodeWork(answer): &YugabyteAnswer,
        _: &YugabytePrerequisite,
        read: VerifiedRead<'_, Host>,
        _: bool,
    ) -> Result<()> {
        // Its only row can be out of the archive by now. The answer has kept what it said.
        if read.rows.missing_singleton() {
            return Ok(());
        }
        let is_same = Self::node_work_in(read)? == **answer;
        is_same.then_some(()).ok_or_else(|| locate_error!(invalid()))
    }

    fn continues(
        _: YugabyteQuestion,
        _: &[(&YugabytePrerequisite, &YugabyteAnswer)],
        _: &Host::Incident,
        _: &Host::Capture,
        _: (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<Nomination<YugabytePrerequisite>>> {
        Ok(None)
    }

    fn follows(_: &YugabytePrerequisite, _: &[(&YugabytePrerequisite, &YugabyteAnswer)]) -> bool {
        true
    }

    fn is_due(_: &YugabytePrerequisite, _: &[(&YugabytePrerequisite, &YugabyteAnswer)], _: u32) -> bool {
        true
    }

    fn input_from<'a>(_: &YugabytePrerequisite, _: &'a YugabyteAnswer) -> Option<&'a DiagnosticEvidenceRef> {
        None
    }
}

impl YugabyteAnswer {
    /// Whether it is about the node, the minutes and the trouble that the proof names.
    pub(super) fn belongs_to(&self, proof: &YugabytePrerequisite) -> bool {
        let Self::NodeWork(answer) = self;
        answer.work.request == *proof.node_work()
    }
}

impl<Read: 'static> YugabyteFact<Read> {
    fn node_work_in<Host: FollowupHost<Fact: Lends<Self>>>(read: VerifiedRead<'_, Host>) -> Result<NodeWorkAnswer> {
        let row = read.single_fact::<Self, _>(Self::node_work)?;
        NodeWorkAnswer::from_row(read.receipts, row)
    }
}

impl<Host, Read> ExplainsAnswers<Host> for YugabyteFact<Read>
where
    Host: ReportHost<
            Fact: Lends<Self>,
            Record: StatementRow<Row: StoredRow>,
            Incident: ShowsIncident<YugabyteDiagnosticIncident>,
        >,
    Read: 'static,
{
    fn explain(
        YugabyteAnswer::NodeWork(answer): &YugabyteAnswer,
        _: &Reopened<'_, Host, YugabytePrerequisite, YugabyteAnswer>,
    ) -> Result<IncidentExplanation> {
        answer.retained_explanation()
    }
}
