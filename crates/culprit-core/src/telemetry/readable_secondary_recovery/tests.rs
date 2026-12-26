use super::{
    ActivityRequestFocus, EngineFact, MssqlReadableSecondaryRecoveryPoint, PostgresReadableSecondaryRecoveryPoint,
    SecondaryRecoveryPoint, SourceReadFocus, SourceReadQuestion, recovery_source_read,
};
use crate::facts::PostgresFact;
use crate::telemetry::{
    CurrentRequestWorkSnapshot, SourceReadPrerequisite,
    current_request_work::tests::{focus, mssql, postgres},
    publication::project_record,
};
use culprit_model::identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership};

/// The reader left the replica before the endpoints could be read.
fn departed_reader<Endpoint>(
    mut input: CurrentRequestWorkSnapshot,
) -> SecondaryRecoveryPoint<ActivityRequestFocus, Endpoint> {
    input.context.database_writable = Some(false);
    let partition = input.context.partition.clone();
    SecondaryRecoveryPoint {
        focus: Box::new(focus(&input, partition)),
        observed_at: input.context.observed_from.clone(),
        checked_until: input.context.observed_until.clone(),
        context: input.context,
        binding: FocusedRequestBinding::ParticipantMissing,
        membership: FocusedRequestMembership::NotObserved,
        request_end: BlockingRequestState::NotRead,
        before: None,
        after: None,
    }
}

#[test]
fn a_reader_that_left_the_replica_is_published_by_reference_and_answers_only_its_own_question() {
    let postgres: PostgresReadableSecondaryRecoveryPoint = departed_reader(postgres::copy_snapshot());
    let mssql: MssqlReadableSecondaryRecoveryPoint = departed_reader(mssql::input());
    let requests = [postgres.focus.clone(), mssql.focus.clone()];
    for (fact, request) in [PostgresFact::ReadableSecondaryRecovery(Box::new(postgres)).into(), EngineFact::from(mssql)]
        .into_iter()
        .zip(requests)
    {
        let engine = fact.engine();
        let question = SourceReadFocus {
            basis: Box::new(request.parent.clone()),
            target: request.target.clone(),
            question: SourceReadQuestion::ReadableSecondaryRecovery,
            prerequisite: SourceReadPrerequisite::ObservedReadableSecondaryReader(
                culprit_protocol::secondary_recovery::SecondaryReader { request: request.clone() },
            ),
        };
        let (source, record) = recovery_source_read(fact.clone(), &question, Vec::new()).unwrap();
        assert!(fact.recovery_reader(&source).is_some_and(|window| !window.observed()), "{engine:?}");
        let mut other = request.clone();
        other.epoch = "another-process".into();
        assert!(!fact.fits_readable_secondary_recovery_request(&other, &source), "{engine:?}");
        let published = serde_json::to_string(&project_record(&record, &source).unwrap()).unwrap();
        assert!(published.contains(&request.key().unwrap()), "{engine:?} names the request by its key");
        assert!(!published.contains(".invalid"), "{engine:?} keeps its server private: {published}");
    }
}
