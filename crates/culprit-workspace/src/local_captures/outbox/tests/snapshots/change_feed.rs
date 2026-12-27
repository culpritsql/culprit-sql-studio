use super::*;
use crate::capture_fixtures::own_reports;
#[tokio::test]
async fn local_change_feed_reopens_the_original_outbox_and_explains_without_a_native_source_or_event_dedupe() {
    for case in ChangeFeedCase::ALL {
        let (source, rows) = change_feed_evidence(case);
        let fixture = LocalCaptureFixture::snapshot(source.clone(), rows).await;
        let result = analyze(
            &reader(&fixture, CompletedCaptureBudget::default()),
            &fixture.manifest.capture.observation_id,
            own_reports::change_feed::ANALYSIS,
        )
        .await
        .unwrap();
        assert_eq!(result.original().read().description, source);
        assert_eq!(result.original().read().origin.capture.capture, fixture.manifest.capture);
        assert_eq!(fixture.manifest.source_queries, 0);
        let LocalSnapshotReport::Engine(report) = result.report() else { panic!("the engine's own report") };
        let report = own_reports::change_feed::only(report);
        assert!(report.limitations.contains(&culprit_model::t!("view.change_feed.limit.delivery")));
        assert_eq!(report.sources, source.observation.snapshot().unwrap().sources);
    }
}
