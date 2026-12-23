use super::*;

#[test]
fn a_full_outbox_never_stops_the_worker_that_empties_it() {
    let policy = DeliveryPolicy { max_attempts: 2, ..Default::default() };
    let emitted = std::sync::atomic::AtomicU32::new(0);
    let callback = |_: Option<&DeliveryEntry>, result: Result<DeliveryEntry>| {
        assert!(result.is_err());
        emitted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    };
    let report = Report(&callback);
    for full in [OutboxProblem::CapturesFull, OutboxProblem::BytesFull, OutboxProblem::AnalysisFull] {
        let mut failed = 0;
        for _ in 0..policy.max_attempts * 2 {
            handle_turn(Err(full.error()), &report, policy, "archive", &mut failed).unwrap();
        }
    }
    assert_eq!(emitted.load(std::sync::atomic::Ordering::SeqCst), 12);
    for refused in [OutboxProblem::Integrity, OutboxProblem::SourceUnconfirmed, OutboxProblem::Capacity] {
        assert!(handle_turn(Err(refused.error()), &report, policy, "archive", &mut 0).is_err());
    }
    let mut failed = 0;
    let transport = || DeliveryProblem::Transport.error();
    handle_turn(Err(transport()), &report, policy, "archive", &mut failed).unwrap();
    assert!(handle_turn(Err(transport()), &report, policy, "archive", &mut failed).is_err());
}
