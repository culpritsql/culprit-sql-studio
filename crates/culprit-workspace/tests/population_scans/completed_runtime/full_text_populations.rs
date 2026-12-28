use super::*;
use crate::capture_fixtures::full_text_populations::FullTextPopulationCase;
use crate::capture_fixtures::full_text_populations::full_text_population_evidence;
use crate::capture_fixtures::own_reports;
use culprit_model::plan::digest;
use culprit_protocol::SourceShutdown;
use culprit_protocol::capture_history::MAX_RECORDED_OPERATIONAL_READS;
use culprit_workspace::LocalSnapshotAnalysis;
async fn analyze_original(captured: &Captured) -> LocalSnapshotAnalysis {
    let result = captured.analyze(own_reports::full_text_populations::ANALYSIS).await;
    let LocalCapturedAnalysis::Snapshot(result) = result else { panic!() };
    result
}
#[tokio::test]
async fn completed_full_text_original_attaches_only_after_scan_shutdown_and_replays_without_original_files() {
    for case in FullTextPopulationCase::ALL {
        let (source, rows) = full_text_population_evidence(case);
        let captured = Captured::from_source("shop", source.clone(), rows).await;
        let (_home, workspace, state) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
        let result = crate::observed::run(
            &workspace,
            culprit_protocol::provider_observation::ProviderReadKind::Scan,
            async |operation| {
                workspace
                    .scan_populations_with_completed_capture(
                        "shop",
                        &options(),
                        CompletedCaptureScanInput {
                            analysis: CompletedCaptureAnalysis::new(own_reports::full_text_populations::ANALYSIS),
                            ..captured.input(&captured.outbox.delivery(), &CancellationToken::new())
                        },
                        operation,
                    )
                    .await
            },
        )
        .await
        .unwrap();
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
        let populations =
            culprit_mssql::facts::scan::SavedOriginals::FullTextPopulations.copies(&result.requested.snapshot);
        let [RecordedOperationalRead::Captured { read }] = populations.as_slice() else { panic!() };
        assert_eq!(read.description, source);
        assert!(read.is_valid());
        let reports = own_reports::full_text_populations::section(&result.requested.sections).unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].original.as_ref().unwrap().context, read.context().unwrap());
        assert_eq!(reports[0].source.state, source.observation.snapshot().unwrap().sources[0].state);
        assert_eq!(result.populations.len(), 2);
        assert!(result.populations.iter().all(|report| {
            culprit_mssql::facts::scan::SavedOriginals::FullTextPopulations.iter(&report.snapshot).next().is_none()
                && own_reports::full_text_populations::section(&report.sections).is_none()
        }));
        let expected =
            serde_json::to_value(own_reports::full_text_populations::section(&result.requested.sections)).unwrap();
        let id = result.requested.snapshot.id.clone();
        drop(captured);
        let replay = workspace.reports().at("shop", &id).unwrap();
        assert_eq!(
            serde_json::to_value(own_reports::full_text_populations::section(&replay.sections)).unwrap(),
            expected
        );
        assert_eq!(displayed_own(&replay, "mssql", "full_text_populations"), expected);
        assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    }
}
#[tokio::test]
async fn imported_exact_repeats_and_late_same_identity_conflicts_follow_the_single_replay_policy() {
    let (source, rows) = full_text_population_evidence(FullTextPopulationCase::Processing);
    let captured = Captured::from_source("shop", source, rows).await;
    let (_home, workspace, _) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
    let analysis = analyze_original(&captured).await;
    let first = analysis.original().read().clone();
    let original = RecordedOperationalRead::Captured { read: Box::new(first.clone()) };
    let mut snapshot = snapshots().requested;
    culprit_mssql::facts::scan::SavedOriginals::FullTextPopulations
        .replace_for_test(&mut snapshot, vec![original.clone(), original.clone()]);
    let restored = serde_json::from_slice(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
    let roster = workspace.roster();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let replay = culprit_core::analysis::analyze_admitted(restored, &[], roster, owner).unwrap();
    assert_eq!(own_reports::full_text_populations::section(&replay.sections).unwrap().len(), 1);
    assert_eq!(
        culprit_mssql::facts::scan::SavedOriginals::FullTextPopulations.iter(&replay.snapshot).count(),
        2,
        "raw repeated originals remain untouched"
    );
    let mut contradictory = first;
    contradictory.origin.capture.manifest_sha256 = digest(b"different-original-manifest").into();
    assert!(contradictory.is_valid(), "untrusted saved structural validity is not collection consistency");
    let marker =
        RecordedOperationalRead::Unavailable { reason: culprit_model::message!("view.full_text_populations.invalid") };
    let mut populations = vec![original];
    populations.extend(std::iter::repeat_n(marker, MAX_RECORDED_OPERATIONAL_READS + 1));
    populations.push(RecordedOperationalRead::Captured { read: Box::new(contradictory) });
    culprit_mssql::facts::scan::SavedOriginals::FullTextPopulations.replace_for_test(&mut snapshot, populations);
    let before =
        serde_json::to_value(culprit_mssql::facts::scan::SavedOriginals::FullTextPopulations.copies(&snapshot))
            .unwrap();
    let replay = culprit_core::analysis::analyze_admitted(
        serde_json::from_slice(&serde_json::to_vec(&snapshot).unwrap()).unwrap(),
        &[],
        roster,
        owner,
    )
    .unwrap();
    let reports = own_reports::full_text_populations::section(&replay.sections).unwrap();
    assert_eq!(reports.len(), MAX_RECORDED_OPERATIONAL_READS + 1);
    assert!(
        reports
            .iter()
            .all(|report| report.original.is_none() && report.native_rows.is_none() && report.entries.is_empty())
    );
    assert_eq!(
        serde_json::to_value(culprit_mssql::facts::scan::SavedOriginals::FullTextPopulations.copies(&replay.snapshot))
            .unwrap(),
        before
    );
}
#[tokio::test]
async fn a_capture_stays_with_its_connection_and_a_shared_scan_keeps_it() {
    let (source, rows) = full_text_population_evidence(FullTextPopulationCase::Processing);
    let captured = Captured::from_source("shop", source, rows).await;
    let (_home, workspace, state) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
    workspace
        .connections()
        .add(crate::observed::fixture_reader("other-connection", &captured.source().target.engine()))
        .unwrap();
    let original =
        captured.read(mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::FullTextPopulations)).await;
    assert!(
        attach(
            &workspace,
            "other-connection",
            mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::FullTextPopulations),
            original
        )
        .await
        .is_err()
    );
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    let original =
        captured.read(mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::FullTextPopulations)).await;
    let report = attach(
        &workspace,
        "shop",
        mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::FullTextPopulations),
        original,
    )
    .await
    .unwrap();
    let shared = shared_replay(&workspace, &report);
    assert_same_section(
        own_reports::full_text_populations::section(&shared.sections),
        own_reports::full_text_populations::section(&report.sections),
    );
    assert_eq!(
        culprit_mssql::facts::scan::SavedOriginals::FullTextPopulations.copies(&shared.snapshot),
        culprit_mssql::facts::scan::SavedOriginals::FullTextPopulations.copies(&report.snapshot)
    );
}
