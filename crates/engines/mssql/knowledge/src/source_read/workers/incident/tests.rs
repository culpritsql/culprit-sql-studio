//! Who fills the worker queue: requests that hold workers on the crowded scheduler, and sessions whose locks keep
//! workers waiting. A request that waits itself is a victim.
use super::*;
use crate::{
    activity::MssqlActivityPoint,
    request_work::workers::{MssqlWorkerTask, MssqlWorkerWait, NativeWorkerStarvationPoint, worker_point_key},
    source_read::WORKER_QUEUE_SOURCE,
    test_support::{
        page_waits::reference,
        workers::{checked, native_point, request},
    },
};
use culprit_model::{
    Counter, NativeIdentity, SourceState,
    i18n::MessageValue,
    message,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::{
    NativeReadContext, NativeRecordIdentity,
    activity::{CodeContent, CodeIdentity, CodePhase, RequestCode},
    derived_diagnosis::participants::{DerivedHolding, HeldAmount, HeldUnit},
    source_read::SnapshotReceipts,
};
use serde_json::json;

const LOGIN: &str = "2020-01-01T07:00:00.1533333";

/// A server whose scheduler 0 has a queue. Every session added runs one request.
struct Server(NativeWorkerStarvationPoint);

impl Server {
    fn new() -> Self {
        let mut point = native_point();
        point.requests.clear();
        point.tasks.clear();
        let mut server = Self(point);
        server.session(
            "50",
            Some(json!({ "class": "worker-queue", "native_type": "THREADPOOL", "elapsed_ms": "900",
                "owners": [], "resources": null, "identified_resources": [] })),
        );
        server
    }

    fn session(&mut self, id: &str, wait: Option<serde_json::Value>) -> &mut Self {
        let mut observation: MssqlActivityPoint = request(id);
        observation.waiting_on_lock = Some(wait.as_ref().is_some_and(|wait| wait["class"].is_null()));
        observation.wait = wait.map(|wait| serde_json::from_value(wait).unwrap());
        self.0.requests.push(checked(observation));
        self
    }

    /// The session holds one parallel worker on this scheduler, waiting for a lock of `blocker` if there is one.
    fn worker(&mut self, session: i16, scheduler: u32, blocker: Option<i16>) -> &mut Self {
        let nth = self.0.tasks.len() + 1;
        let address = |kind: char| format!("{kind}{nth:015}");
        let mut task: MssqlWorkerTask = native_point().tasks.remove(0);
        let key = request::<MssqlActivityPoint>(&session.to_string()).key;
        task.address = address('A');
        task.scheduler_id = Some(scheduler);
        task.scheduler_work_queue_count = Some(Counter::new(u64::from(scheduler == 0)));
        task.session_id = Some(session);
        task.request = Some(key.clone());
        let worker = task.worker.as_mut().unwrap();
        worker.address = address('B');
        worker.task_address = Some(address('A'));
        task.wait = blocker.map(|blocker| MssqlWorkerWait {
            task_address: address('A'),
            session_id: Some(session),
            execution_context_id: task.execution_context_id,
            native_type: "LCK_M_X".into(),
            elapsed_ms: Some(Counter::new(700)),
            request_id: task.request_id,
            scheduler_id: Some(scheduler),
            parent_node_id: task.parent_node_id,
            request: Some(key),
            blocking_task_address: None,
            blocking_session_id: Some(blocker),
            blocking_execution_context_id: None,
        });
        self.0.tasks.push(task);
        self
    }

    fn explain(&self) -> IncidentExplanation {
        self.answer().retained_explanation(&self.0).unwrap()
    }

    fn answer(&self) -> WorkerStarvationAnswer {
        let point = &self.0;
        assert!(point.is_valid());
        let key = worker_point_key(&point.context, &point.observed_at).unwrap();
        let asked = NativeReadContext {
            observed_from: "2020-01-01T11:59:59Z".into(),
            observed_until: "2020-01-01T11:59:59Z".into(),
            ..point.context.clone()
        };
        let answered = reference(NativeRecordIdentity::Operational { source: WORKER_QUEUE_SOURCE.into(), key }, 0);
        let read = SnapshotReceipts {
            basis: reference(NativeRecordIdentity::Activity(request::<MssqlActivityPoint>("50").key), 0),
            basis_context: asked,
            result: answered.capture_ref(),
            result_context: point.context.clone(),
            source_state: SourceState::Collected,
        };
        WorkerStarvationAnswer::from_point(read, &answered, point).unwrap()
    }
}

fn lock_wait(owner: &str) -> Option<serde_json::Value> {
    Some(json!({
        "class": null, "native_type": "LCK_M_X", "elapsed_ms": "700",
        "owners": [{ "kind": "session", "id": owner, "generation": LOGIN }],
        "resources": null, "identified_resources": []
    }))
}

fn workers(amount: u64, total: u64) -> DerivedHolding {
    DerivedHolding::Measured(HeldAmount::new(Counter::new(amount), Some(Counter::new(total)), HeldUnit::Workers))
}

fn held(incident: &IncidentExplanation, session: &str) -> Option<DerivedHolding> {
    let is_it = |entry: &&DerivedParticipant| entry.actor.as_ref().unwrap().session().unwrap().id == session;
    incident.participants.entries.iter().find(is_it).unwrap().sightings[0].held.clone()
}

fn sessions(incident: &IncidentExplanation, role: Role) -> Vec<String> {
    let taking_part = incident.participants.entries.iter().filter(|entry| entry.is(role));
    taking_part.map(|entry| entry.actor.as_ref().unwrap().session().unwrap().id).collect()
}

#[test]
fn one_lock_owner_is_named_once_however_many_requests_it_holds_up() {
    let mut server = Server::new();
    server.session("43", lock_wait("44")).session("44", None).session("45", lock_wait("44"));
    let incident = server.worker(43, 0, Some(44)).worker(45, 0, Some(44)).explain();
    assert_eq!(sessions(&incident, Role::Holder), ["44"]);
    let waits = incident.participants.edges.iter().map(|edge| edge.waiter.as_str()).collect::<Vec<_>>();
    assert_eq!(waits.len(), 2, "each of the two waits for it");
    assert!(sessions(&incident, Role::Contributor).is_empty(), "whoever waits for a lock is no cause of its own");
}

/// Everybody in the answer would be looked for on the wrong server.
#[test]
fn an_answer_that_names_another_server_than_the_one_that_was_read_is_refused() {
    let mut answer = Server::new().answer();
    assert!(answer.is_valid());
    answer.worker_scope.native = NativeIdentity::new("another");
    assert!(answer.worker_scope.is_valid() && !answer.is_valid());
}

/// Whether the answer names this session, with so many of the workers.
fn names(incident: &IncidentExplanation, key: Holder, session: &str, workers: u32, total: u32) -> bool {
    let session = MessageValue::Digits(session.into());
    says(
        incident,
        &match key {
            Holder::Blocker => {
                message!("view.worker_starvation.holder.blocker", session = session, workers = workers, total = total)
            }
            Holder::Request => {
                message!("view.worker_starvation.holder.request", session = session, workers = workers, total = total)
            }
        },
    )
}

#[derive(Clone, Copy)]
enum Holder {
    Blocker,
    Request,
}

fn says(incident: &IncidentExplanation, sentence: &Message) -> bool {
    let holds = |claim: &Message| matches!(claim, Message::Sequence { messages, .. } if messages.contains(sentence));
    incident.claims.iter().any(|(_, claim)| holds(claim))
}

/// Somebody who forgot to commit runs nothing, and holds up everybody.
#[test]
fn a_session_that_runs_nothing_is_named_if_most_workers_wait_for_its_locks() {
    let mut server = Server::new();
    for id in ["43", "45", "46"] {
        server.session(id, lock_wait("44"));
    }
    server.session("42", None).worker(42, 0, None).worker(42, 0, None);
    let incident = server.worker(43, 0, Some(44)).worker(45, 0, Some(44)).worker(46, 0, Some(44)).explain();
    assert!(names(&incident, Holder::Blocker, "44", 3, 5), "{:?}", incident.claims);
    assert_eq!(sessions(&incident, Role::Holder), ["44"]);
}

#[test]
fn half_of_the_workers_are_not_most_of_them() {
    let mut server = Server::new();
    server.session("43", lock_wait("44")).session("45", lock_wait("44")).session("42", None);
    let incident =
        server.worker(43, 0, Some(44)).worker(45, 0, Some(44)).worker(42, 0, None).worker(42, 0, None).explain();
    assert!(names(&incident, Holder::Request, "42", 2, 4), "{:?}", incident.claims);
    assert_eq!(sessions(&incident, Role::Holder), ["44"], "it is listed all the same");
}

#[test]
fn the_end_of_a_chain_of_locks_is_named() {
    let mut server = Server::new();
    server.session("44", lock_wait("41"));
    for id in ["43", "45", "46"] {
        server.session(id, lock_wait("44"));
    }
    server.worker(44, 0, Some(41)).worker(43, 0, Some(44)).worker(45, 0, Some(44)).worker(46, 0, Some(44));
    let incident = server.explain();
    assert!(names(&incident, Holder::Blocker, "41", 4, 4), "{:?}", incident.claims);
    assert!(sessions(&incident, Role::Holder).contains(&"41".to_owned()));
}

#[test]
fn without_a_common_blocker_the_request_with_the_most_workers_comes_first() {
    let mut server = Server::new();
    server.session("42", None).session("45", None);
    let incident = server.worker(42, 0, None).worker(45, 0, None).worker(45, 0, None).worker(45, 0, None).explain();
    assert!(names(&incident, Holder::Request, "45", 3, 4), "{:?}", incident.claims);
    assert_eq!(sessions(&incident, Role::Contributor), ["45", "42"]);
    assert_eq!(held(&incident, "45"), Some(workers(3, 4)));
    assert_eq!(held(&incident, "42"), Some(workers(1, 4)));
}

/// Only the workers where others wait for one count, for the request as for all of them.
#[test]
fn a_request_holds_what_it_has_where_others_wait_and_whoever_waits_for_a_lock_holds_nothing() {
    let mut server = Server::new();
    server.session("42", None).session("43", lock_wait("44")).session("45", None);
    server.worker(42, 0, None).worker(42, 0, None).worker(42, 1, None).worker(43, 0, Some(44)).worker(45, 1, None);
    let incident = server.explain();
    assert_eq!(held(&incident, "42"), Some(workers(2, 3)), "one of its three is on a scheduler without a queue");
    for (session, why) in [("43", "it waits itself"), ("45", "nobody waits for a worker there")] {
        assert_eq!(held(&incident, session), None, "{why}");
    }
}

#[test]
fn many_requests_with_one_worker_each_are_said_to_share_the_workers() {
    let mut server = Server::new();
    server.session("42", None).session("45", None);
    let incident = server.worker(42, 0, None).worker(45, 0, None).explain();
    assert!(says(&incident, &message!("view.worker_starvation.holder.many", requests = 2)), "{:?}", incident.claims);
}

/// The server can have no worker left for new connections while this read sees no request that has one.
#[test]
fn a_read_that_shows_nobodys_workers_says_so_and_how_long_new_connections_wait() {
    let mut server = Server::new();
    for (address, elapsed_ms) in [("C1", 4_000), ("C2", 9_000)] {
        let mut task = Server::new().worker(42, 0, Some(44)).0.tasks[0].wait.clone().unwrap();
        (task.task_address, task.native_type) = (format!("{address:0>16}"), "THREADPOOL".into());
        (task.session_id, task.request_id, task.execution_context_id) = (None, None, None);
        (task.request, task.blocking_session_id) = (None, None);
        task.elapsed_ms = Some(Counter::new(elapsed_ms));
        server.0.threadpool_waits.push(task);
    }
    let incident = server.explain();
    assert!(says(&incident, &message!("view.worker_starvation.no_qualified_contributor")), "{:?}", incident.claims);
    let longest = MessageValue::Duration(9_000.0);
    let longest = message!("view.worker_starvation.unassigned_longest", longest = longest);
    assert!(incident.limitations.contains(&longest), "{:?}", incident.limitations);
}

#[test]
fn workers_on_a_scheduler_without_a_queue_are_no_cause() {
    let incident =
        Server::new().session("42", None).session("45", None).worker(42, 0, None).worker(45, 1, None).explain();
    assert_eq!(sessions(&incident, Role::Contributor), ["42"]);
    assert_eq!(sessions(&incident, Role::Context), ["45"]);
}

/// A person who reads a batch as the statement that ran looks for the cause in the wrong place.
#[test]
fn the_batch_of_a_request_without_a_statement_is_no_statement() {
    let mut server = Server::new();
    server.session("42", None).worker(42, 0, None);
    let request = &mut server.0.requests.iter_mut().find(|row| row.observation.key.session.id == "42").unwrap();
    let text = DefinitionPayload::from_redacted_text("EXEC dbo.fill; DELETE FROM dbo.basket".into());
    let identity = CodeIdentity::new(NativeIdentity::new("02AB"));
    let batch = RequestCode { identity, content: CodeContent::Batch { text }, phase: CodePhase::Ended };
    request.observation.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
    (request.observation.statement_identity, request.observation.query_hash) = (None, None);
    request.observation.code = Some(batch.clone());

    let incident = server.explain();
    let is_it = |entry: &&DerivedParticipant| entry.actor.as_ref().unwrap().session().unwrap().id == "42";
    let [ran] = incident.participants.entries.iter().find(is_it).unwrap().statements.as_slice() else { panic!() };
    assert_eq!(ran.statement().code, Some(batch));
    assert!(!ran.statement().sql.is_available());
}
