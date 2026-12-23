//! Saved originals come from the real local Outbox boundary; the later scan never supplies native authority.

use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;
fn fixture_route(id: &str) -> crate::LocalCaptureRoute<'_> {
    crate::LocalCaptureRoute {
        id,
        generation: culprit_native_collector::collector::analytical::test_support::FIXTURE_ROUTE_GENERATION,
    }
}
use super::*;
use crate::capture_fixtures::cdc::CdcCase;
use crate::capture_fixtures::cdc::cdc_evidence;
use crate::capture_fixtures::change_feed::ChangeFeedCase;
use crate::capture_fixtures::change_feed::change_feed_evidence;
use crate::{
    LocalCaptureAnalysisKind, LocalCaptureReader, LocalCaptureRequest, LocalCapturedAnalysis, LocalSnapshotAnalysis,
    OutboxCaptureReader,
};
use culprit_core::{ResolvedSnapshot, telemetry::*};
use culprit_model::{coverage::SourceState, limits::OperationGuard};
use culprit_native_collector::collector::analytical::test_support::LocalCaptureFixture;
use culprit_native_collector::collector::outbox::CompletedCaptureBudget;
#[cfg(test)]
use culprit_portable_roster::engine_ids;
async fn original(family: MssqlChangeCaptureFamily) -> LocalSnapshotAnalysis {
    let (source, rows) = match family {
        MssqlChangeCaptureFamily::Cdc => cdc_evidence(CdcCase::ErrorAndProgress),
        MssqlChangeCaptureFamily::ChangeFeed => change_feed_evidence(ChangeFeedCase::PartialErrors),
    };
    let fixture = LocalCaptureFixture::snapshot(source, rows).await;
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let kind = match family {
        MssqlChangeCaptureFamily::Cdc => {
            LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Cdc)
        }
        MssqlChangeCaptureFamily::ChangeFeed => {
            LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::ChangeFeed)
        }
    };
    let result = reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route("local-evidence")),
            connection: "local-evidence",
            observation_id: &fixture.manifest.capture.observation_id,
            analysis: kind,
            operation: guard.handle(),
        })
        .await
        .unwrap();
    let LocalCapturedAnalysis::Snapshot(result) = result else { panic!() };
    result
}
fn snapshot() -> Snapshot {
    serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json"))).unwrap()
}
#[tokio::test]
async fn independent_original_families_replay_idempotently_after_current_database_and_member_drift() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let cdc = original(MssqlChangeCaptureFamily::Cdc).await.into_read();
    let feed = original(MssqlChangeCaptureFamily::ChangeFeed).await.into_read();
    let mut saved = snapshot();
    saved.identity = None;
    saved.server.database = "later-unrelated-database".into();
    for read in [cdc.clone(), cdc.clone()] {
        mssql::CDC.admit(owner, read).unwrap().attach(&mut saved).unwrap();
    }
    mssql::CHANGE_FEED.admit(owner, feed.clone()).unwrap().attach(&mut saved).unwrap();
    assert_eq!(culprit_core::facts::mssql::change_capture_originals(&saved, MssqlChangeCaptureFamily::Cdc).len(), 1);
    assert_eq!(
        culprit_core::facts::mssql::change_capture_originals(&saved, MssqlChangeCaptureFamily::ChangeFeed).len(),
        1
    );
    let saved: Snapshot = serde_json::from_slice(&serde_json::to_vec(&saved).unwrap()).unwrap();
    let report = culprit_core::analysis::analyze_admitted(saved, &[], &roster, owner).unwrap();
    let cdc_report = &report.sections.cdc().unwrap()[0];
    let feed_report = &report.sections.change_feed().unwrap()[0];
    assert_eq!(cdc_report.context.as_ref().unwrap().target, cdc.description.target);
    assert_eq!(feed_report.context.as_ref().unwrap().partition, feed.description.partition);
    assert_eq!(
        cdc_report.context.as_ref().unwrap().observed_until,
        cdc.description.observation.snapshot().unwrap().observed_until
    );
    assert_eq!(feed_report.source_state, SourceState::Partial);
    assert_eq!(feed_report.sources[2].records, 2);
    let displayed = serde_json::to_value(crate::reports::display(&report)).unwrap();
    assert!(displayed.get("change_capture").is_none());
    assert!(displayed["snapshot"].get("operations").is_none());
    assert_eq!(
        *crate::reports::displayed_detail(&displayed, "native", "cdc").unwrap(),
        serde_json::to_value(report.sections.cdc()).unwrap()
    );
    assert_eq!(
        *crate::reports::displayed_detail(&displayed, "native", "change_feed").unwrap(),
        serde_json::to_value(report.sections.change_feed()).unwrap()
    );
    assert_eq!(
        culprit_core::facts::mssql::change_capture_originals(&report.snapshot, MssqlChangeCaptureFamily::Cdc)[0],
        RecordedOperationalRead::Captured { read: cdc }
    );
    assert_eq!(
        culprit_core::facts::mssql::change_capture_originals(&report.snapshot, MssqlChangeCaptureFamily::ChangeFeed)[0],
        RecordedOperationalRead::Captured { read: feed }
    );
}
#[tokio::test]
async fn registered_original_rejects_another_route_owner_and_another_settled_scan() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL, engine_ids::MYSQL]).unwrap();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let foreign = roster.require(&engine_ids::MYSQL).unwrap();
    let read = original(MssqlChangeCaptureFamily::Cdc).await.into_read();
    assert!(mssql::CDC.admit(foreign, read.clone()).is_err());
    let evidence = mssql::CDC.admit(owner, read).unwrap();
    let mut other = snapshot();
    other.server.engine = foreign.id();
    let before = serde_json::to_value(&other).unwrap();
    assert!(evidence.attach(&mut other).is_err());
    assert_eq!(before, serde_json::to_value(&other).unwrap());
}

#[tokio::test]
async fn foreign_family_and_changed_original_receipts_never_keep_a_measured_survivor() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let engine = roster.require(&engine_ids::MSSQL).unwrap();
    let read = original(MssqlChangeCaptureFamily::Cdc).await.into_read();
    assert!(mssql::CHANGE_FEED.admit(engine, read.clone()).is_err());
    let mut owner = RecordedChangeCaptureHistories::default();
    assert!(owner.append(MssqlChangeCaptureFamily::ChangeFeed, read.clone()).is_err());
    assert!(owner.originals(MssqlChangeCaptureFamily::Cdc).is_empty());
    assert!(owner.originals(MssqlChangeCaptureFamily::ChangeFeed).is_empty());
    owner.append(MssqlChangeCaptureFamily::Cdc, read.clone()).unwrap();
    owner.append(MssqlChangeCaptureFamily::Cdc, read.clone()).unwrap();
    assert_eq!(owner.originals(MssqlChangeCaptureFamily::Cdc).len(), 1);
    let mut saved = snapshot();
    mssql::CDC.admit(engine, read.clone()).unwrap().attach(&mut saved).unwrap();
    let mut changed = read.clone();
    changed.read_complete = false;
    assert!(mssql::CDC.admit(engine, changed.clone()).unwrap().attach(&mut saved).is_err());
    // Imported raw histories remain inspectable even when a file bypasses the append owner.
    let mut imported = serde_json::to_value(&saved).unwrap();
    imported["observations"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|obs| obs["body"]["kind"] == "engine" && obs["body"]["data"]["fact"]["kind"] == "change-capture")
        .unwrap()["body"]["data"]["fact"]["data"]["cdc"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::to_value(RecordedOperationalRead::Captured { read: changed }).unwrap());
    let saved: Snapshot = serde_json::from_value(imported).unwrap();
    let raw = culprit_core::facts::mssql::change_capture_originals(&saved, MssqlChangeCaptureFamily::Cdc).to_vec();
    let report = culprit_core::analysis::analyze_admitted(saved, &[], &roster, engine).unwrap();
    assert_eq!(
        culprit_core::facts::mssql::change_capture_originals(&report.snapshot, MssqlChangeCaptureFamily::Cdc),
        raw
    );
    let cdc = &report.sections.cdc().unwrap()[0];
    assert_eq!(cdc.source_state, SourceState::Unavailable);
    assert!(cdc.context.is_none() && cdc.entries.is_empty());
}
#[tokio::test]
async fn sharing_withdraws_both_independent_histories_instead_of_masking_or_reissuing_original_receipts() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&engine_ids::MSSQL).unwrap();
    let mut saved = snapshot();
    for (family, rule) in
        [(MssqlChangeCaptureFamily::Cdc, mssql::CDC), (MssqlChangeCaptureFamily::ChangeFeed, mssql::CHANGE_FEED)]
    {
        rule.admit(owner, original(family).await.into_read()).unwrap().attach(&mut saved).unwrap();
    }
    let shared =
        culprit_core::redact::redact_snapshot_in(&ResolvedSnapshot::open(&saved, &roster, owner).unwrap()).unwrap();
    let twice =
        culprit_core::redact::redact_snapshot_in(&ResolvedSnapshot::open(&shared, &roster, owner).unwrap()).unwrap();
    assert_eq!(
        culprit_core::facts::mssql::change_capture_originals(&shared, MssqlChangeCaptureFamily::Cdc),
        culprit_core::facts::mssql::change_capture_originals(&twice, MssqlChangeCaptureFamily::Cdc)
    );
    assert_eq!(
        culprit_core::facts::mssql::change_capture_originals(&shared, MssqlChangeCaptureFamily::ChangeFeed),
        culprit_core::facts::mssql::change_capture_originals(&twice, MssqlChangeCaptureFamily::ChangeFeed)
    );
    for originals in [
        culprit_core::facts::mssql::change_capture_originals(&shared, MssqlChangeCaptureFamily::Cdc),
        culprit_core::facts::mssql::change_capture_originals(&shared, MssqlChangeCaptureFamily::ChangeFeed),
    ] {
        assert!(matches!(&originals[0], RecordedOperationalRead::Unavailable { .. }));
        assert!(!serde_json::to_string(originals).unwrap().contains("original-instance"));
    }
    let report = culprit_core::analysis::analyze_admitted(shared, &[], &roster, owner).unwrap();
    let cdc = &report.sections.cdc().unwrap()[0];
    let feed = &report.sections.change_feed().unwrap()[0];
    assert!(cdc.context.is_none() && feed.context.is_none());
    assert!(cdc.entries.is_empty() && feed.entries.is_empty());
    assert!(!cdc.read_complete && !feed.read_complete);
}
