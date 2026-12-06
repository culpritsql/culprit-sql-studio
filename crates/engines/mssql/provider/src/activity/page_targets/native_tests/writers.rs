//! Native writer workload and the decoder pin for the exact focused role.
pub(crate) mod workload;

#[cfg(test)]
mod tests {
    use crate::activity::page_targets::tests::{page_wait, reader, successful_replies};
    use culprit_core::{evidence::test_support::page_writer::focused_role_matches, telemetry::*};

    #[tokio::test]
    async fn focused_counter_role_requires_the_exact_qualified_result_without_filling_generic_context() {
        let writer = crate::activity::page_targets::writers::test_focus().await;
        let mut owner = reader(successful_replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")]));
        let focused = owner.capture_focused_page_wait_targets(&writer.waiter).await.unwrap();
        assert_eq!(owner.close().await, SourceShutdown::Quiescent);
        let page = &culprit_core::facts::mssql::bind_page_wait(focused.capture.snapshot.observations[0].clone());
        let result = focused.result;
        let source = CollectionDescription {
            target: focused.capture.collection_target(),
            partition: focused.capture.source_partition().unwrap(),
            source: crate::sources::PAGE_WAIT_TARGETS.name.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::engine_snapshot(
                StateSnapshotDescription {
                    dataset: SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets),
                    observed_from: focused.capture.snapshot.observed_from.clone(),
                    observed_until: focused.capture.snapshot.observed_until.clone(),
                    records: 1,
                    sources: vec![StateSourceCoverage::observed(
                        crate::sources::PAGE_WAIT_TARGETS.name.into(),
                        1,
                        false,
                    )],
                },
                culprit_core::facts::MssqlFact::FocusedPageWaitScope { result: Box::new(result.clone()) },
            ),
        };
        let generic = source.snapshot_read_context().unwrap();
        assert_eq!(generic.database_writable, None);
        assert!(focused_role_matches(&result, &writer.waiter, page, Some(true)));
        assert_eq!(generic.database_writable, None, "focused admission never fills the generic role");
        assert!(!focused_role_matches(&result, &writer.waiter, page, None));
        assert!(!focused_role_matches(&result, &writer.waiter, page, Some(false)));

        let mut foreign = result.clone();
        foreign.focus.participant_mut().parent.record_id = digest(b"another-original-page-wait");
        assert!(foreign.is_valid());
        assert!(!focused_role_matches(&foreign, &writer.waiter, page, Some(true)));
        for state in [FocusSourceState::Changed, FocusSourceState::Unverified] {
            let mut unavailable = result.clone();
            unavailable.source = state;
            unavailable.request = PageWaitRequestState::Unverified;
            unavailable.wait = PageWaitRelation::Unqualified;
            assert!(unavailable.is_valid());
            assert!(!focused_role_matches(&unavailable, &writer.waiter, page, Some(true)));
        }
        for role in [None, Some(false)] {
            let mut changed = result.clone();
            changed.focus.participant_mut().database_writable = role;
            let matching_original = changed.focus.clone();
            assert!(!focused_role_matches(&changed, &matching_original, page, Some(true)));
        }
    }
}
