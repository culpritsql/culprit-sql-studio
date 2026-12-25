//! A page wait that only the activity poll has seen.
use crate::{
    activity::MssqlActivityPoint,
    diagnostic_signal::MssqlDiagnosticSignal,
    request_work::page_waits::report::incident::unexplained,
    test_support::{
        activity::{ActivitySource, frame, receipts},
        page_waits::waiting,
        request_memory::context,
    },
};
use culprit_model::{NativeIdentity, message, wait_resources::WaitResourceKind};
use culprit_protocol::{DiagnosticLifecycle, derived_diagnosis::explanation::IncidentExplanation};

fn explained(waiter: MssqlActivityPoint) -> String {
    let context = context();
    let source = ActivitySource::read(&context, &context.observed_from, 1);
    let signal = MssqlDiagnosticSignal::PageWait {
        key: waiter.key.clone(),
        statement_identity: waiter.statement_identity.clone(),
        resource: waiter.wait.as_ref().unwrap().identified_resources[0].clone(),
    };
    let rows = [waiter];
    let receipts = receipts(&source, &rows);
    let frame = frame(&source, &rows, &receipts, true);
    let explanation: IncidentExplanation<()> =
        unexplained(&frame, &rows[0], &signal, DiagnosticLifecycle::Active, None).unwrap();
    explanation.mechanism.unwrap().render()
}

#[test]
fn only_a_wait_without_a_statement_says_that_its_statement_is_unknown() {
    let unknown = message!("view.page_waits.no_statement").render();
    let mut waiter: MssqlActivityPoint = waiting("61", WaitResourceKind::MemoryPage).request;
    waiter.statement_identity = None;
    assert!(explained(waiter.clone()).contains(&unknown));
    waiter.statement_identity = Some(NativeIdentity::new("native-handle").qualified("statement_start_offset", "0"));
    assert!(!explained(waiter).contains(&unknown));
}
