use super::*;
use crate::plan::deadlock::LockHolder;

fn process(id: &str, victim: bool) -> DeadlockProcess {
    DeadlockProcess { id: format!("process{id}"), session: Some(id.into()), victim, ..Default::default() }
}

/// `waiter` wanted what `holder` had.
fn wanted(name: &str, waiter: &str, holder: &str) -> DeadlockResource {
    let of = |id: &str| vec![LockHolder { process: format!("process{id}"), mode: None }];
    DeadlockResource {
        id: name.into(),
        kind: "keylock".into(),
        holders: of(holder),
        waiters: of(waiter),
        ..Default::default()
    }
}

fn report(processes: Vec<DeadlockProcess>, locks: Vec<DeadlockResource>) -> Deadlock {
    Deadlock::with_id(Digest::sha256(b"the report"), "fixture", None, processes, locks)
}

/// The sessions 1 and 2 waited for each other, and so did 3 and 4. The server writes all processes first, then all locks.
fn two_pairs() -> Deadlock {
    let processes = vec![process("1", true), process("3", true), process("2", false), process("4", false)];
    let locks = vec![wanted("a", "1", "2"), wanted("c", "3", "4"), wanted("b", "2", "1"), wanted("d", "4", "3")];
    report(processes, locks)
}

/// The sessions and the locks of each deadlock.
fn told(deadlocks: &[Deadlock]) -> Vec<(Vec<&str>, Vec<&str>)> {
    fn sessions(of: &Deadlock) -> Vec<&str> {
        of.processes.iter().filter_map(|process| process.session.as_deref()).collect()
    }
    fn locks(of: &Deadlock) -> Vec<&str> {
        of.resources.iter().map(|lock| lock.id.as_str()).collect()
    }
    deadlocks.iter().map(|it| (sessions(it), locks(it))).collect()
}

#[test]
fn each_deadlock_has_its_own_sessions_and_locks_and_says_what_it_is() {
    let parts =
        two_pairs().separate(|deadlock| deadlock.explanation = format!("{} sessions", deadlock.processes.len()));
    assert_eq!(told(&parts), [(vec!["1", "2"], vec!["a", "b"]), (vec!["3", "4"], vec!["c", "d"])]);
    assert!(parts.iter().all(|deadlock| deadlock.explanation == "2 sessions" && deadlock.source == "fixture"));
}

/// A saved report has other names for its locks, and no statements.
#[test]
fn the_id_of_a_deadlock_depends_only_on_its_report_and_its_sessions() {
    let ids = |report: Deadlock| report.separate(|_| {}).into_iter().map(|it| it.id).collect::<Vec<_>>();
    let first = ids(two_pairs());
    assert_ne!(first[0], first[1]);
    assert!(!first.contains(&two_pairs().id));
    let mut saved = two_pairs();
    for (lock, name) in saved.resources.iter_mut().zip(["r1", "r2", "r3", "r4"]) {
        lock.id = name.into();
    }
    saved.processes[0].statement = Some("SELECT ?".into());
    assert_eq!(ids(saved), first);
    assert_ne!(ids(Deadlock { id: Digest::sha256(b"another report").into_string(), ..two_pairs() }), first);
}

/// The server ends somebody in each deadlock, so what has no victim is none. It must not vanish either.
#[test]
fn whatever_has_no_victim_or_no_lock_stays_with_the_first_one() {
    let mut whole = two_pairs();
    whole.processes.extend([process("5", false), process("6", false), process("7", true)]);
    whole.resources.push(wanted("e", "5", "6"));
    let parts = whole.separate(|_| {});
    assert_eq!(told(&parts), [(vec!["1", "2", "5", "6", "7"], vec!["a", "b", "e"]), (vec!["3", "4"], vec!["c", "d"])]);
}

#[test]
fn a_report_with_one_deadlock_stays_as_it_is() {
    let mut one_victim = two_pairs();
    one_victim.processes[1].victim = false;
    let without_locks = Deadlock { resources: vec![], ..two_pairs() };
    // Two threads of one parallel query are one session.
    let mut one_session = two_pairs();
    one_session.processes[1].session = Some("1".into());
    for whole in [one_victim, without_locks, one_session, report(vec![], vec![])] {
        assert_eq!(whole.clone().separate(|_| panic!("it is explained already")), [whole]);
    }
}
