use super::RequestMemoryEvidence;
use crate::telemetry::ExecutionGrantObservation;
use culprit_mssql::{
    request_work::memory::ExecutionGrantState,
    test_support::request_memory::{associated, context, observation},
};
use culprit_protocol::{CollectionTarget, SourcePartition};

#[test]
fn the_same_native_spelling_cannot_borrow_another_engines_wait_meaning() {
    let roster = culprit_portable_roster::builtin_roster();
    assert_eq!(
        crate::own_policies(&crate::analysis::test_access(&culprit_portable_roster::engine_ids::MSSQL).resolved().id())
            .wait_rules
            .mechanism("ASYNC_NETWORK_IO"),
        Some(culprit_model::waits::WaitMechanism::ClientResultOutput)
    );
    for engine in
        roster.engines().map(|owner| owner.id()).filter(|engine| *engine != culprit_portable_roster::engine_ids::MSSQL)
    {
        let access = crate::analysis::test_access(&engine);
        assert_eq!(
            crate::own_policies(&access.resolved().id()).wait_rules.mechanism("ASYNC_NETWORK_IO"),
            None,
            "{engine:?}"
        );
        let mut native_context = context();
        let CollectionTarget::Database(database) = &mut native_context.target else { panic!() };
        database.engine = engine.clone();
        let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut native_context.partition else {
            panic!()
        };
        member.engine = engine.clone();
        let mut holder: ExecutionGrantObservation = observation("holder", ExecutionGrantState::Granted);
        associated(&mut holder);
        let rows = [&holder];
        assert!(
            RequestMemoryEvidence { context: &native_context, observations: &rows }.explain_in(None, access).is_err(),
            "{engine:?}"
        );
    }
}
