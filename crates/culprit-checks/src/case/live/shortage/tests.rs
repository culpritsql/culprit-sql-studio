use super::{SeenSessions, shortages};
use crate::{
    blocking::{
        SeenAt,
        made_up_engine::{
            ENGINE, Point, QUEUE, index, receipt, request, session_owner, waits_for_memory, waits_on, with_memory,
        },
        taking_part,
    },
    case::{Case, JudgedCase},
};
use culprit_check_kit::{
    incident_limit::{DeclaredTrouble, IncidentLimit, Trouble, WaitLimit},
    own_signals::{GeneralQuestion, OwnSignal, OwnWords, SeenInPoll, SignalName, Unexplained},
    who::WORKERS,
};
use culprit_model::{
    ActivityKey, Counter, EngineId, NativeIdentity, Result, StateSourceCoverage,
    coverage::{QueryMemoryGap, UnlistedQueryMemory, UnlistedReservations},
    derived_diagnosis::{DerivedAttributionStatus, DerivedParticipantRole as Role},
    i18n::Message,
    message,
    reports::dashboard::TileStatus,
};
use culprit_protocol::{
    activity::{ActivityLock, ActivityWaitClass, NativeSessionDetails},
    blocking::{Contended, LiveShortage},
    derived_diagnosis::responsibility::{Responsibility, Suspect},
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    diagnostic_scope::DiagnosticScope,
    own_focus::SeenByRead,
    recipes::{Asks, Trigger},
};
use std::{borrow::Cow, collections::BTreeMap};

const AT: &str = "2026-11-13T11:00:00.1Z";

const MEMORY: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Session(Role::Holder), Suspect::Session(Role::Contributor)],
    unknown: || message!("view.case.who.workers"),
};

/// This engine sees a trouble of its own in each request that waits for something of which there isn't enough.
struct RunsShort(ActivityKey, ActivityWaitClass);

fn seen_in(row: &Point) -> Vec<RunsShort> {
    let class = row.request_wait().and_then(|wait| wait.class);
    class.map(|class| RunsShort(row.key.clone(), class)).into_iter().collect()
}

impl Trouble for RunsShort {
    fn declared(&self) -> DeclaredTrouble {
        DeclaredTrouble {
            of: TroubleOf::Server,
            limit: IncidentLimit::Wait(WaitLimit::WAIT),
            responsible: if self.1 == ActivityWaitClass::ExecutionGrant { MEMORY } else { WORKERS },
            trigger: Trigger::Own(("RunsShort", Asks::Reads(&["made-up.holders", "made-up.others"]))),
            over: IncidentRecovery::CompleteScope(AfterRestart::Over),
        }
    }
    fn shared_trouble(&self) -> Option<Cow<'_, str>> {
        None
    }
    fn contended(&self) -> Option<Contended> {
        Some(Contended::Shortage(self.1))
    }
}

impl OwnSignal for RunsShort {
    fn is_valid(&self) -> bool {
        true
    }
    fn activity_key(&self) -> &ActivityKey {
        &self.0
    }
    fn name(&self) -> SignalName {
        SignalName::Kind("other")
    }
    fn general_question(&self) -> GeneralQuestion {
        GeneralQuestion::Nothing
    }
    fn seen_by_read(&self) -> Option<SeenByRead<'_>> {
        None
    }
    fn fits_scope<Source>(&self, _: &DiagnosticScope<Source>) -> bool {
        true
    }
    fn unanswered<N: NativeSessionDetails, L: ActivityLock, Source>(
        &self,
        _: Unexplained<'_>,
        _: Option<SeenInPoll<'_, N, L, Source>>,
    ) -> Result<OwnWords> {
        Ok(OwnWords::AroundTheWait { waited: None, action: message!("view.unanswered.action.client") })
    }
    fn missing_right(&self) -> Option<Message> {
        None
    }
}

fn answered(rows: &[Point], gap: Option<&QueryMemoryGap>) -> Vec<LiveShortage> {
    let (index, nobody) = (index(rows), BTreeMap::new());
    let seen = SeenAt { query_memory: gap, ..SeenAt::new(&index, &nobody, AT, true) };
    let coverage = StateSourceCoverage::collected("sessions".into(), rows.len() as u32);
    let engine = EngineId::from_static("made-up");
    shortages(SeenSessions { engine: &engine, seen, coverage: &coverage }, &ENGINE, seen_in).unwrap()
}

fn only(rows: &[Point], gap: Option<&QueryMemoryGap>) -> LiveShortage {
    let [one] = answered(rows, gap).try_into().expect("one shortage");
    one
}

fn waits_for(id: &str, class: ActivityWaitClass, ms: u64) -> Point {
    let mut row = waits_for_memory(id);
    let wait = row.wait.as_mut().unwrap();
    (wait.class, wait.elapsed_ms) = (Some(class), Some(Counter::new(ms)));
    row
}

fn notes(shortage: &LiveShortage) -> Vec<&str> {
    shortage.notes.iter().map(|note| note.as_str()).collect()
}

/// The incident about the request that waited longest, from the same rows.
fn of_an_incident(rows: &[Point], key: &ActivityKey, class: ActivityWaitClass, rule: Responsibility) -> JudgedCase {
    let receipts: Vec<_> = rows.iter().map(receipt).collect();
    let receipts: BTreeMap<_, _> = rows.iter().zip(&receipts).map(|(row, one)| (row.key.clone(), one)).collect();
    let index = index(rows);
    let seen = SeenAt::new(&index, &receipts, AT, true);
    let mut case = Case::default();
    case.merge(taking_part(&seen, key, Some(&Contended::Shortage(class)), &ENGINE).unwrap()).unwrap();
    case.judge(rule)
}

#[test]
fn the_screen_names_whoever_has_the_memory_as_the_incident_does() {
    let memory = ActivityWaitClass::ExecutionGrant;
    let rows = [
        waits_for("75", memory, 2_000),
        with_memory(request("62"), 4_096),
        waits_for("76", memory, 7_000),
        request("63"),
    ];
    let seen = only(&rows, None);
    assert_eq!((seen.waited_for, seen.waiters, seen.longest_wait_ms), (memory, 2, Some(Counter::new(7_000))));
    assert_eq!(seen.status, TileStatus::Watch);
    assert_eq!(
        seen.headline.as_str(),
        "2 sessions wait for memory to run queries (QUERY_MEMORY). The longest has waited 7.0 s."
    );

    let incident = of_an_incident(&rows, &rows[2].key, memory, MEMORY);
    assert!(incident.participants.entries.iter().any(|one| one.is(Role::Contributor)));
    assert_eq!(seen.case.status, incident.verdict.status);
    assert_eq!(seen.case.headline.as_ref().map(|said| said.message()), incident.verdict.headline);
    assert!(seen.case.headline.unwrap().text().contains("62"));
    assert_eq!(seen.case.participants.entries.len(), incident.participants.entries.len());
    assert_eq!(seen.advice.unwrap().as_str(), message!("view.unanswered.action.client").render());
}

#[test]
fn a_shortage_whose_holders_no_row_shows_names_the_read_that_does() {
    let workers = [waits_for("75", ActivityWaitClass::WorkerQueue, 40_000), request("62")];
    let seen = only(&workers, None);
    assert_eq!((seen.case.status, seen.status), (DerivedAttributionStatus::Unestablished, TileStatus::Bad));
    let asked = "This view doesn't show who had it. A collector asks the server for that with made-up.holders.";
    assert_eq!(notes(&seen), [asked]);
    assert!(seen.headline.as_str().starts_with("1 session waits for a free worker thread"));

    let memory = [waits_for_memory("75"), with_memory(request("62"), 4_096)];
    assert!(!notes(&only(&memory, None)).contains(&asked), "the rows name the holder");
}

#[test]
fn the_screen_says_whom_it_could_not_show() {
    let rows = [waits_for_memory("75"), with_memory(request("62"), 4_096)];
    let unlisted = UnlistedReservations::of(&NativeIdentity::new(QUEUE), [300, 200].map(Counter::new)).unwrap();
    let unlisted =
        UnlistedQueryMemory { counted: vec![unlisted], at_least: false, others_are_hidden: false, unread_queues: None };
    let said = only(&rows, unlisted.gap().as_ref());
    assert!(notes(&said)[0].contains("2 requests that aren't listed had"), "{:?}", notes(&said));
}

/// A chain already says who holds the lock.
#[test]
fn only_what_there_is_not_enough_of_is_a_shortage() {
    let blocker = request("61");
    let mut waiter: Point = request("60");
    waits_on(&mut waiter, vec![session_owner(&blocker)]);
    assert_eq!(answered(&[waiter, blocker], None), []);
    assert_eq!(answered(&[with_memory(request("62"), 4_096)], None), [], "nobody waits for it");
}

#[test]
fn each_shortage_has_an_answer_of_its_own_and_the_most_urgent_comes_first() {
    let class = |row: &LiveShortage| row.waited_for;
    let rows = [
        waits_for_memory("75"),
        waits_for("76", ActivityWaitClass::WorkerQueue, 40_000),
        waits_for("77", ActivityWaitClass::CompilationAdmission, 10),
    ];
    let order: Vec<_> = answered(&rows, None).iter().map(class).collect();
    assert_eq!(
        order,
        [ActivityWaitClass::WorkerQueue, ActivityWaitClass::ExecutionGrant, ActivityWaitClass::CompilationAdmission]
    );
}
