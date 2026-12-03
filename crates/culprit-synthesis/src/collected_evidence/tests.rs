use super::*;
use culprit_core::{Engine, telemetry::*};
use culprit_evidence::{
    analytical::{
        evidence::*,
        indexes::ProjectionIndexes,
        test_support::{self, ReadOnlyFixture},
    },
    delivery::{object_store::ObjectRecoveryReader, recovery::reopen},
};
use std::sync::Arc;

pub(super) async fn capture_selected(
    source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
    sequence: u64,
    at: &str,
    families: &[EvidenceFamily],
) -> EvidenceCapture {
    capture_selected_with_budget(source, rows, sequence, at, families, EvidenceReadBudget::default()).await
}

async fn capture_selected_with_budget(
    source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
    sequence: u64,
    at: &str,
    families: &[EvidenceFamily],
    budget: EvidenceReadBudget,
) -> EvidenceCapture {
    let until = (chrono::DateTime::parse_from_rfc3339(at).unwrap() + chrono::Duration::seconds(1)).to_rfc3339();
    let fixture = ReadOnlyFixture::capture_at(source, rows, sequence, at, &until).await;
    let recovery = ObjectRecoveryReader::open(fixture.transport(), fixture.contract.clone()).await.unwrap();
    let range = reopen(&recovery, &fixture.manifest.range_id).await.unwrap();
    EvidenceReader::new(fixture.store.clone(), Arc::new(ProjectionIndexes::new(fixture.transport())))
        .read_capture(&range, families, budget, Some(&recovery))
        .await
        .unwrap()
}

#[test]
fn the_ordered_archive_placeholders_keep_the_existing_snapshot_contract() {
    // SHA-256 of the historical source IDs, in snapshot order, joined by newlines.
    assert_eq!(
        digest(source_id::ARCHIVE_PLACEHOLDERS.join("\n").as_bytes()),
        "0ca3fe3772a2ea37f009ae1ed3f696b7949b10851e4eee82cc43dd96746cb632"
    );
}

#[tokio::test]
async fn the_cache_archive_reports_the_recorded_child_source() {
    let (source, rows) = test_support::completed_spill_evidence_cases()
        .into_iter()
        .find(|case| case.name == "recorded_spills")
        .unwrap()
        .runtime;
    assert_eq!(source.source, CACHED_RUNTIME_READ_SOURCE);
    let native_sources = source.observation.snapshot().unwrap().sources.clone();
    let archive =
        capture_selected(source, rows, 1, "2020-01-01T12:00:00Z", &[EvidenceFamily::OperationalSamples]).await;
    let replay = crate::collected_resources::completed_spills(&archive, None).unwrap();
    let [original] = native_sources.as_slice() else { panic!("expected one native read") };
    let [outcome] = replay.report.sources.as_slice() else { panic!("expected the native read's coverage") };
    assert_eq!(outcome.source, original.source);
    assert_eq!(outcome.state, SourceState::Collected);
    assert_eq!(replay.report.observed_rows, 1);
}

#[tokio::test]
async fn captured_property_reports_keep_their_words_and_require_the_original_owner() {
    let (source, rows) = test_support::database_properties_evidence(test_support::DatabasePropertiesCase::Exact);
    let archive =
        capture_selected(source, rows, 1, "2020-01-01T12:00:00Z", &[EvidenceFamily::OperationalSamples]).await;
    let full = culprit_core::builtin_roster();
    let legacy = crate::collected_resources::database_properties(&archive).unwrap();
    let scoped = crate::collected_resources::database_properties_in(&archive, &full).unwrap();
    assert_eq!(serde_json::to_vec(&legacy).unwrap(), serde_json::to_vec(&scoped).unwrap());

    let excluded = culprit_core::Roster::new([]).unwrap();
    let error = crate::collected_resources::database_properties_in(&archive, &excluded).unwrap_err();
    assert_eq!(error.code, culprit_core::ErrorCode::InvalidInput);
    assert_eq!(error.message, "Can't tell which database engine this is");
    assert_eq!(error.hint.as_deref(), Some("mssql"));
}

#[tokio::test]
async fn registering_native_ids_does_not_add_unavailable_sources_to_unrelated_archives() {
    let pipeline = culprit_checks::Pipeline::builtin();
    let (source, rows) = test_support::backup_history_evidence(test_support::BackupHistoryCase::MsdbNative);
    let mssql = capture_selected(source, rows, 1, "2020-01-01T12:00:00Z", &[EvidenceFamily::OperationalSamples]).await;
    let backup = analyze_operational_original(
        &mssql.verified_original().unwrap(),
        &catalogs::CatalogContext::default(),
        &pipeline,
    )
    .unwrap();
    let (source, rows) = test_support::settings_finding_evidence(test_support::SettingsFindingCase::Enabled);
    let postgres =
        capture_selected(source, rows, 2, "2020-01-01T12:00:00Z", &[EvidenceFamily::SettingObservations]).await;
    let settings = analyze_settings_original(&postgres.verified_original().unwrap(), &pipeline).unwrap();

    let backup_posture = [(culprit_core::POSTURE_SOURCE, SourceState::Collected)];
    for (report, engine, native, state, expected_extra) in [
        (backup.report, Engine::Mssql, MSSQL_BACKUP_HISTORY_SOURCE, SourceState::Partial, backup_posture.as_slice()),
        (settings.report, Engine::Postgres, source_id::SETTINGS, SourceState::Collected, &[]),
    ] {
        let snapshot = report.snapshot;
        assert_eq!(snapshot.server.engine, engine);
        assert_eq!(snapshot.source_outcome(native).unwrap().state, state);
        let extra: Vec<_> = snapshot
            .sources
            .iter()
            .filter(|outcome| !source_id::ARCHIVE_PLACEHOLDERS.contains(&outcome.source.as_str()))
            .map(|outcome| (outcome.source.as_str(), outcome.state))
            .collect();
        assert_eq!(extra, expected_extra, "{engine:?} archive sources beyond the historical placeholders");
    }
}

struct NeverPrepare;
impl culprit_checks::Prepare for NeverPrepare {
    fn name(&self) -> &str {
        "refused-original"
    }

    fn prepare_in(&self, _: &mut Snapshot, _: culprit_core::EngineAccess) {
        panic!("an excluded original reached the analysis pipeline");
    }
}

fn assert_owner_refusal(error: culprit_core::Error, roster: &Roster, engine: Engine) {
    let expected = roster.require(&engine).unwrap_err();
    assert_eq!((error.code, error.message, error.hint), (expected.code, expected.message, expected.hint));
}

#[tokio::test]
async fn scoped_query_and_catalog_replay_refuse_before_running_the_pipeline() {
    let (source, rows) = window_fixture::case(6, Some("orders-generation"));
    let queries = capture_selected(
        source,
        rows,
        301,
        "2020-01-01T12:00:00Z",
        &[
            EvidenceFamily::QueryDefinitions,
            EvidenceFamily::PlanDefinitions,
            EvidenceFamily::QueryRuntime,
            EvidenceFamily::QueryWaits,
        ],
    )
    .await;
    let (source, rows) = test_support::table_storage_evidence(test_support::TableStorageCase::Rowstore);
    let catalog =
        capture_selected(source, rows, 302, "2020-01-01T12:00:00Z", &[EvidenceFamily::OperationalSamples]).await;
    let original = catalog.verified_original().unwrap();
    let engine = catalog.source().target.engine();
    let full = culprit_core::builtin_roster();
    let owner = full.require(&engine).unwrap();
    let pipeline = culprit_checks::Pipeline::builtin();
    let legacy = analyze_catalog_originals(&original, &[&original], &pipeline).unwrap();
    let admitted = analyze_catalog_originals_in(&original, &[&original], &pipeline, &full, owner).unwrap();
    assert_eq!(serde_json::to_vec(&legacy.report).unwrap(), serde_json::to_vec(&admitted.report).unwrap());
    assert_eq!(serde_json::to_vec(&legacy.limitations).unwrap(), serde_json::to_vec(&admitted.limitations).unwrap());

    let excluded = Roster::new([Engine::Sqlite]).unwrap();
    let pipeline = pipeline.with_prepare(Arc::new(NeverPrepare));
    let error = analyze_in(&queries, None, &pipeline, &excluded).unwrap_err();
    assert_owner_refusal(error, &excluded, queries.source().target.engine());
    let Err(error) = analyze_catalog_originals_in(&original, &[&original], &pipeline, &excluded, owner) else {
        panic!("catalog owner must be admitted by the operation roster")
    };
    assert_owner_refusal(error, &excluded, engine);
}

#[tokio::test]
async fn scoped_blocking_and_cached_plans_bind_the_original_before_interpretation() {
    let (source, rows) = test_support::blocking_evidence(test_support::BlockingCase::Matched);
    let activity =
        capture_selected(source, rows, 303, "2020-01-01T12:00:00Z", &[EvidenceFamily::ActivityObservations]).await;
    let (source, rows) = test_support::object_definition_retained_input_evidence();
    let cached = capture_selected_with_budget(
        source,
        rows,
        304,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::ObjectDefinitions],
        EvidenceReadBudget { recovery_payloads: Some(RecoveryPayloadBudget::default()), ..Default::default() },
    )
    .await;
    use crate::collected_resources::{blocking, blocking_in, cached_plans, cached_plans_in};
    let full = culprit_core::builtin_roster();
    let legacy = blocking(&activity).unwrap();
    let admitted = blocking_in(&activity, &full).unwrap();
    assert_eq!(serde_json::to_vec(&legacy).unwrap(), serde_json::to_vec(&admitted).unwrap());
    let legacy = cached_plans(&cached).unwrap();
    assert!(legacy.report.entries.iter().any(|entry| entry.plan.is_some()));
    let admitted = cached_plans_in(&cached, &full).unwrap();
    assert_eq!(serde_json::to_vec(&legacy).unwrap(), serde_json::to_vec(&admitted).unwrap());

    let excluded = Roster::new([Engine::Sqlite]).unwrap();
    assert_owner_refusal(blocking_in(&activity, &excluded).unwrap_err(), &excluded, activity.source().target.engine());
    assert_owner_refusal(cached_plans_in(&cached, &excluded).unwrap_err(), &excluded, cached.source().target.engine());
}
