//! What SQL Server says about its own signals while no answer has come.
use super::{MssqlActivityPoint, Signal};
use crate::test_support::{
    activity::{ActivitySource, frame, receipts},
    page_waits::{holder, request, waiting},
    request_memory::context,
    told,
};
use culprit_check_kit::own_signals::{OwnSignal, OwnWords, SeenInPoll, Unexplained};
use culprit_model::{Counter, wait_resources::WaitResourceKind};
use culprit_protocol::{
    DiagnosticLifecycle, activity::ActivityWait, derived_diagnosis::explanation::IncidentExplanation,
};
use std::convert::Infallible;

/// Its question is still open.
const NOT_YET: Unexplained<'_> = Unexplained { issue: None, lifecycle: DiagnosticLifecycle::Active };

/// A request in this wait, for so many milliseconds if anybody measured them.
fn waits(native: &str, elapsed: Option<u64>) -> MssqlActivityPoint {
    let mut point = request("61");
    point.wait = Some(ActivityWait {
        class: crate::activity::waits::activity_wait_class(native),
        identified_resources: Vec::new(),
        native_type: Some(native.into()),
        elapsed_ms: elapsed.map(Counter::new),
        owners: Vec::new(),
        resources: None,
    });
    point
}

fn words(signal: &Signal, request: &MssqlActivityPoint) -> OwnWords {
    let rows = std::slice::from_ref(request);
    let context = context();
    let source = ActivitySource::read(&context, &context.observed_from, rows.len());
    let receipts = receipts(&source, rows);
    let frame = frame(&source, rows, &receipts, true);
    signal.unanswered(NOT_YET, Some(SeenInPoll { frame: &frame, request })).unwrap()
}

/// If no poll shows the request, or if it can't be read any more.
fn words_without_a_poll(signal: &Signal) -> IncidentExplanation {
    signal.unanswered(NOT_YET, None::<SeenInPoll<'_, Infallible, Infallible, ()>>).unwrap().alone(NOT_YET)
}

#[test]
fn a_wait_with_a_signal_of_its_own_says_what_the_request_waited_for() {
    for (native, waited, look_for) in [
        ("RESOURCE_SEMAPHORE", "the memory to run its query", "sys.dm_exec_query_memory_grants"),
        ("RESOURCE_SEMAPHORE_QUERY_COMPILE", "the memory to compile its query", "parameters"),
        ("THREADPOOL", "a free worker thread (THREADPOOL)", "many threads"),
        ("LOG_RATE_GOVERNOR", "how fast the database may write its log", "smaller batches"),
        ("HADR_THROTTLE_LOG_RATE_SEND_RECV_QUEUE_SIZE", "a replica of the database didn't keep up", "smaller batches"),
        ("HADR_THROTTLE_LOG_RATE_MISMATCHED_SLO", "a smaller compute size than the primary", "same compute size"),
        ("HADR_THROTTLE_LOG_RATE_LOG_SIZE", "so that the log doesn't run out of space", "log_reuse_wait_desc"),
    ] {
        for (elapsed, timed) in [(Some(2_000), true), (None, false)] {
            let waiter = waits(native, elapsed);
            let signal = Signal::request(&waiter).unwrap();
            let OwnWords::AroundTheWait { waited: said, action } = words(&signal, &waiter) else { panic!("{native}") };
            let said = said.unwrap().render();
            assert!(said.contains(waited) && said.contains("waited 2.0 s") == timed, "{said}");
            assert!(action.render().contains(look_for), "{native}");
        }
    }
}

/// Nobody may see an incident without a word about what happened, also if the poll that showed the wait is gone.
#[test]
fn every_signal_says_that_its_cause_is_unknown_and_what_helps() {
    let on_page: MssqlActivityPoint = waiting("61", WaitResourceKind::MemoryPage).request;
    let page = Signal::pages(&on_page).next().unwrap();
    let mut signals = vec![(page, on_page.clone()), (Signal::from_task(&holder().0).unwrap(), on_page)];
    for native in ["RESOURCE_SEMAPHORE", "RESOURCE_SEMAPHORE_QUERY_COMPILE", "THREADPOOL", "LOG_RATE_GOVERNOR"] {
        let waiter = waits(native, Some(2_000));
        signals.push((Signal::request(&waiter).unwrap(), waiter));
    }
    let mut seen = [false; 6];
    for (signal, waiter) in &signals {
        // A new signal gets the next number, one more place above, and a request in this list.
        let number = match signal {
            Signal::PageWait { .. } => 0,
            Signal::PageTaskWait { .. } => 1,
            Signal::RequestMemory { .. } => 2,
            Signal::CompilationAdmission { .. } => 3,
            Signal::WorkerStarvation { .. } => 4,
            Signal::LogRateGovernance { .. } => 5,
        };
        seen[number] = true;
        let of_row = words(signal, waiter).alone(NOT_YET);
        assert!(of_row.victim_summary.is_some() && of_row.action.is_some(), "{signal:?}");
        assert!(told(&of_row).contains("not known yet"), "{signal:?}: {}", told(&of_row));
        let alone = words_without_a_poll(signal);
        assert!(told(&alone).contains("not known yet"), "{signal:?}: {}", told(&alone));
        assert_eq!(alone.action, of_row.action, "{signal:?}");
    }
    assert_eq!(seen, [true; 6]);
}

#[test]
fn the_wait_for_a_page_names_the_page() {
    let waiter: MssqlActivityPoint = waiting("61", WaitResourceKind::MemoryPage).request;
    let signal = Signal::pages(&waiter).next().unwrap();
    let OwnWords::Whole(said) = words(&signal, &waiter) else { panic!("the page is all there is to say") };
    assert!(said.victim_summary.unwrap().render().contains("page 7:1:4144"));
}
