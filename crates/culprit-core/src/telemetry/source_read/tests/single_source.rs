//! Recipe lookup and the native result source are distinct obligations.
use crate::telemetry::{
    CollectionDescription, PagedSnapshotDescription, RecipeSelector, SourceObservation, SourceReadQuestion,
    StateSnapshotDescription,
};
use culprit_model::{SourceContinuity, StateSourceCoverage, plan::digest};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{NativeReadContext, SourcePartition};

#[test]
fn the_selected_worker_source_cannot_change_in_an_empty_or_provisional_response() {
    let context = crate::telemetry::native_read_context::tests::read_context();
    let question = SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation);
    let source = culprit_mssql::read_sources::activity::WORKER_QUEUE.id;
    assert_eq!(question.selector(), RecipeSelector::source(question.collection(), source));
    assert_only_source(question, &context, source);
}

#[test]
fn selecting_the_whole_profile_collection_still_requires_its_native_source() {
    let context = crate::telemetry::native_read_context::tests::read_context();
    assert_collection_source(
        SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile),
        &context,
        culprit_mssql::request_work::execution_profile::CURRENT_EXECUTION_PROFILE_SOURCE,
    );
}

pub(super) fn assert_collection_source(question: SourceReadQuestion, context: &NativeReadContext, expected: &str) {
    assert_eq!(question.selector(), RecipeSelector::Collection(question.collection()));
    assert_only_source(question, context, expected);
}

#[test]
fn secondary_recovery_uses_the_same_fixed_source_for_both_supported_engines() {
    for mut context in
        [crate::telemetry::native_read_context::tests::read_context(), super::transaction_metadata::result_context()]
    {
        context.database_writable = Some(false);
        assert_collection_source(
            SourceReadQuestion::ReadableSecondaryRecovery,
            &context,
            culprit_protocol::READABLE_SECONDARY_RECOVERY_SOURCE,
        );
    }
}

fn assert_only_source(question: SourceReadQuestion, context: &NativeReadContext, expected: &str) {
    let dataset = question.dataset().unwrap();
    let other = culprit_mssql::read_sources::activity::PENDING_GRANTS.id;
    for provisional in [false, true] {
        let response = |source: &str, declared: &[&str]| {
            let key = digest(b"controlled-source-focus");
            let observation = if provisional {
                SourceObservation::paged_source_read(
                    PagedSnapshotDescription {
                        dataset,
                        observed_from: context.observed_from.clone(),
                        sources: declared.iter().map(|name| (*name).into()).collect(),
                    },
                    question,
                    key,
                    Box::new(context.clone()),
                )
            } else {
                SourceObservation::source_read(
                    StateSnapshotDescription {
                        dataset,
                        observed_from: context.observed_from.clone(),
                        observed_until: context.observed_until.clone(),
                        records: 0,
                        sources: declared
                            .iter()
                            .map(|name| StateSourceCoverage::collected((*name).into(), 0))
                            .collect(),
                    },
                    question,
                    key,
                    Box::new(context.clone()),
                )
            };
            CollectionDescription {
                target: context.target.clone(),
                partition: SourcePartition::Target,
                source: source.into(),
                continuity: SourceContinuity::Unverified,
                observation,
            }
        };
        let good = response(expected, &[expected]);
        assert!(good.partition_is_consistent());
        assert!(!response(other, &[expected]).partition_is_consistent());
        assert!(!response(expected, &[other]).partition_is_consistent());
        assert!(!response(other, &[other]).partition_is_consistent());
        assert!(!response(expected, &[expected, other]).partition_is_consistent());
        if !provisional {
            assert!(good.observation.covers_request());
            assert!(!response(expected, &[other]).observation.covers_request());
        }
    }
}
