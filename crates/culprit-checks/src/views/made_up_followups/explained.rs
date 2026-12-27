//! What the same made-up engine says about its answer in a report. The host asks for another engine, too, and never
//! shows one of them what belongs to the other.
use super::*;
use culprit_model::{Roster, message};
use culprit_protocol::{
    derived_diagnosis::explanation::IncidentExplanation,
    own_explanations::{AskedQuestion, ExplainsAnswers, Reopened, ReopenedCapture, ReportHost},
    own_followups::AnswersQuestion,
};

impl<Host, Row: PartialEq> ExplainsAnswers<Host> for OwnFact<Row>
where
    Host: ReportHost<Activity = Row, Fact: Lends<Self>, Incident: ShowsSignal<OwnWait>, Capture: AnswersQuestion<()>>,
{
    /// How many rows its question brought in all, and once more if it's still open.
    fn explain(_: &Answer, reopened: &Reopened<'_, Host, Proof, Answer>) -> Result<IncidentExplanation> {
        let mut said = IncidentExplanation::default();
        let mut rows = 0;
        for capture in reopened.captures_for(()) {
            rows += capture.rows()?.len() as u32;
        }
        said.limitations.push(message!("view.incident_history.summary", count = rows));
        let open = reopened.questions.iter().filter(|(_, answer)| answer.is_none()).count() as u32;
        said.limitations.push(message!("view.incident_history.summary", count = open));
        Ok(said)
    }
}

/// The host's unions. The second variant is another engine's.
enum AnyProof {
    MadeUp(Proof),
    Another,
}

#[expect(clippy::large_enum_variant, reason = "a test has one at a time")]
enum AnyAnswer {
    MadeUp(Answer),
    Another,
}

/// The made-up question is about one session. A poll sees more of them.
impl AnswersQuestion<()> for Source {
    fn answered_read(&self, (): ()) -> Option<(&NativeReadContext, SourceState)> {
        None
    }

    fn was_asked(&self, (): ()) -> bool {
        self.snapshot.observations == 1
    }
}

#[derive(Clone, Copy)]
pub(super) struct Saved<'r> {
    source: &'r Source,
    rows: &'r [(DiagnosticEvidenceRef, Record)],
}

impl<'r> ReopenedCapture<'r, Journal> for Saved<'r> {
    fn source(self) -> &'r Source {
        self.source
    }

    fn is_complete(self) -> bool {
        self.rows.len() == self.source.snapshot.observations as usize
    }

    fn record(self, reference: &DiagnosticEvidenceRef) -> Result<Option<&'r Record>> {
        Ok(self.rows.iter().find_map(|(receipt, row)| (receipt == reference).then_some(row)))
    }

    fn rows(self) -> Result<Vec<(DiagnosticEvidenceRef, &'r Record)>> {
        Ok(self.rows.iter().map(|(receipt, row)| (receipt.clone(), row)).collect())
    }
}

impl ReportHost for Journal {
    type Original<'r> = Saved<'r>;
}

fn saved(source: &Source, sessions: &[&str]) -> Vec<(DiagnosticEvidenceRef, Record)> {
    let rows: Vec<_> = sessions.iter().map(|session| running(session)).collect();
    receipts(source, &rows).into_iter().zip(rows.into_iter().map(Record::from)).collect()
}

fn own_proof(proof: &AnyProof) -> Option<&Proof> {
    if let AnyProof::MadeUp(own) = proof { Some(own) } else { None }
}

fn own_answer(answer: &AnyAnswer) -> Option<&Answer> {
    if let AnyAnswer::MadeUp(own) = answer { Some(own) } else { None }
}

#[test]
fn an_engine_explains_its_answer_without_seeing_what_another_engine_asked() {
    let (question, poll) = (source(1), source(2));
    let (row, rows) = (saved(&question, &["7"]), saved(&poll, &["7", "8"]));
    let (read, poll) = (Saved { source: &question, rows: &row }, Saved { source: &poll, rows: &rows });
    let proofs = [AnyProof::MadeUp(Proof::Wait), AnyProof::Another, AnyProof::MadeUp(Proof::Again { after: 30 })];
    let answers = [AnyAnswer::MadeUp(answer(30, read_in("started", false))), AnyAnswer::Another];
    let questions: Vec<AskedQuestion<'_, _, _>> =
        vec![(&proofs[0], Some(&answers[0])), (&proofs[1], Some(&answers[1])), (&proofs[2], None)];
    let (captures, roster) = ([read, poll], Roster::new([], &[]).unwrap());
    let reopened =
        Reopened::<Journal, _, _> { proof: &proofs[0], read, questions, captures: &captures, roster: &roster };

    let own = reopened.for_owner(own_proof(&proofs[0]).unwrap(), own_proof, own_answer);
    let asked: Vec<_> = own.questions.iter().map(|(proof, answer)| (**proof, answer.map(|own| own.seconds))).collect();
    assert_eq!(asked, [(Proof::Wait, Some(30)), (Proof::Again { after: 30 }, None)]);

    let said = <Own as ExplainsAnswers<Journal>>::explain(own_answer(&answers[0]).unwrap(), &own).unwrap();
    let count = |count: u32| message!("view.incident_history.summary", count = count);
    assert_eq!(said.limitations, [count(1), count(1)], "one row without the poll, and one question that's still open");
}
