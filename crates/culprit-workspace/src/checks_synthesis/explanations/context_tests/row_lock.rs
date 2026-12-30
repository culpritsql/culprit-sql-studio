//! An update waits for a row: from the rows that a scripted server sends to what a person reads about it. Each package on
//! this way has its own tests. These show that the packages agree with each other.
use super::*;
use culprit_checks::case::words;
use culprit_core::read_adapter::FrozenObservation;
use culprit_protocol::{
    ActivityWaitOwner, CollectionBudget, CollectionSubject, TransactionWaitOwner, collector_fleet::ActivityPolicy,
};

mod mysql;
mod postgres;
mod yugabyte;

/// The poll, what the question about its wait brought back, and the published diagnosis.
struct Told {
    basis: EvidenceCapture,
    captured: EvidenceCapture,
    diagnosis: DerivedDiagnosis,
}

/// When the poll was judged, when its question was answered, and when the diagnosis was written.
struct Times {
    polled: &'static str,
    answered: &'static str,
    recorded: &'static str,
}

fn of_the_database(selection: CollectionSelection, budget: CollectionBudget) -> CollectionRequest {
    CollectionRequest { subject: CollectionSubject::Database, selection, budget }
}

/// What the rules make of a poll, after those before it.
fn followed(poll: &EvidenceCapture, before: Option<&DiagnosticCheckpoint>, at: &str) -> DiagnosticObservationUpdate {
    let original = poll.verified_original().unwrap();
    let references: Vec<_> =
        (0..original.records().len()).map(|position| original.reference(position).unwrap()).collect();
    let rows: Vec<_> = original
        .records()
        .iter()
        .zip(&references)
        .map(|(row, reference)| {
            let TelemetryRecord::Activity(observation) = &row.row().record else { panic!("a poll has sessions") };
            DiagnosticActivityRow { reference, observation }
        })
        .collect();
    let limits = ActivityPolicy::default();
    observe_diagnostic_activity(original.source(), original.original(), &rows, before, &limits, at).unwrap()
}

/// The first row of the poll is the one that waits. `ask` answers the question about it.
async fn told(
    polled: FrozenObservation,
    times: Times,
    sequence: u64,
    ask: impl AsyncFnOnce(ActivityRequestFocus) -> FrozenObservation,
) -> Told {
    let basis = retained(polled.description, polled.records, sequence).await;
    let (episode, focus) = {
        let begun = followed(&basis, None, times.polled);
        let is_wait = |episode: &DiagnosticEpisode| matches!(episode.signal, DiagnosticSignal::LockWait { .. });
        let episode = begun.checkpoint.episodes.into_iter().find(is_wait).expect("the poll alone is enough for a case");
        let original = basis.verified_original().unwrap();
        let TelemetryRecord::Activity(waiter) = &original.records()[0].row().record else { panic!("a session") };
        let planned = episode.plan_focus(original.source(), waiter, &original.reference(0).unwrap()).unwrap();
        let DiagnosticFocusPlan::Ready(focus) = planned else { panic!("the wait asks who holds the row") };
        let DiagnosticFocus::Blocking { focus, .. } = *focus else { panic!("a question about locks") };
        (episode, focus)
    };
    let held = ask(*focus).await;
    let captured = retained(held.description, held.records, sequence + 1).await;
    let answer = blocking_answer(&basis, &captured, episode, times.answered);
    let history = history_revision(answer, sequence + 2).await;
    let diagnosis = project_at(&[&history, &basis, &captured], vec![], times.recorded).unwrap();
    diagnosis.validate().unwrap();
    Told { basis, captured, diagnosis }
}

impl Told {
    fn incident(&self) -> &DerivedIncident {
        let [incident] = self.diagnosis.incidents.as_slice() else { panic!("{:#?}", self.diagnosis.incidents) };
        incident
    }
}

/// Nobody works in the transaction, so the answer names no session for it, and says how its locks are given back.
fn blames_a_prepared_transaction(told: &Told, waiter: &str, native_id: &str, said: &str) {
    let incident = told.incident();
    assert_eq!(incident.only(Role::Affected).session_id().as_deref(), Some(waiter));
    let [prepared] = incident.others()[..] else { panic!("{:#?}", incident.case.participants) };
    assert!(prepared.is(Role::HeadBlocker), "{prepared:#?}");
    let Some(DerivedActor::WaitOwner(ActivityWaitOwner::Transaction { native_id: named, owner })) = &prepared.actor
    else {
        panic!("not a session: {:?}", prepared.actor)
    };
    assert_eq!((named.as_str(), *owner), (native_id, TransactionWaitOwner::Prepared));
    assert!(incident.blames_no_statement());
    let part: Vec<_> = words::part_in_case(prepared).iter().map(|message| message.render()).collect();
    assert!(part.iter().any(|sentence| sentence == said), "{part:#?}");
    let edges = &incident.case.participants.edges;
    assert!(!edges.is_empty() && edges.iter().all(|edge| edge.waiter != prepared.id()), "it waits for nobody");
}
