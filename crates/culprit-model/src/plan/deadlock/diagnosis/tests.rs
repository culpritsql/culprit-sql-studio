use super::*;
use crate::{i18n::catalog_key_text, plan::deadlock::LockHolder};

/// Two sessions that wait for each other. The first one has a second thread, and a third session is only in the report.
fn report(locks: Vec<DeadlockResource>) -> Deadlock {
    let process = |id: &str, session: Option<&str>| DeadlockProcess {
        id: id.into(),
        session: session.map(str::to_owned),
        ..Default::default()
    };
    let processes = vec![
        process("a", Some("61")),
        process("thread of a", Some("61")),
        process("b", Some("62")),
        process("c", Some("63")),
        process("d", None),
    ];
    Deadlock::new("fixture", None, processes, locks)
}

fn wanted(waiter: &str, holder: &str) -> DeadlockResource {
    let of = |process: &str| vec![LockHolder { process: process.into(), mode: None }];
    DeadlockResource { kind: "keylock".into(), holders: of(holder), waiters: of(waiter), ..Default::default() }
}

#[test]
fn only_a_process_without_a_lock_of_its_session_has_no_place_among_the_others() {
    let named = |graph: &Deadlock| unplaced(graph).map(|process| process.id.clone()).collect::<Vec<_>>();
    assert_eq!(named(&report(vec![wanted("a", "b"), wanted("b", "a")])), ["c", "d"]);
    assert!(named(&report(vec![])).is_empty(), "without any lock nobody can say who belongs to it");
}

#[test]
fn an_explanation_says_whether_the_report_has_processes_without_a_lock() {
    let told = |processes: usize| {
        let mut graph = report(vec![wanted("a", "b"), wanted("b", "a")]);
        graph.processes.truncate(processes);
        let explanation = detect(&graph).explanation(&graph);
        catalog_key_text(explanation.as_catalog().unwrap().0).to_owned()
    };
    assert_eq!(told(5), "core.deadlock.explanation.unplaced");
    assert_ne!(told(3), "core.deadlock.explanation.unplaced");
}
