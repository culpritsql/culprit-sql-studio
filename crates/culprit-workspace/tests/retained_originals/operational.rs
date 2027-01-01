use crate::capture_fixtures::{ReadOnlyFixture, mssql_test_ext::MssqlAnswer, own_reports};
use culprit_core::evidence::EvidenceCapture;
use culprit_core::evidence::NativeProjection;
use culprit_core::retained_synthesis::collected_resources::engine_report_in;
use culprit_core::{source_id, telemetry::*};
use culprit_evidence::analytical::evidence::*;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::{EngineId, Roster, coverage::SourceState};
use culprit_model::{coverage::StateSourceCoverage, error_detail::DeliveryProblem};
use culprit_mssql::plan_capture::cache::CACHED_RUNTIME_READ_SOURCE;
use culprit_protocol::{CollectionTarget, SourcePartition};

fn assert_owner_refusal(error: culprit_model::error::Error, roster: &Roster, engine: EngineId) {
    let expected = roster.require(&engine).unwrap_err();
    assert_eq!((error.code, error.message, error.hint), (expected.code, expected.message, expected.hint));
}

#[tokio::test]
async fn the_cache_archive_reports_the_recorded_child_source() {
    let (source, rows) = crate::capture_fixtures::completed_spills::completed_spill_evidence_cases()
        .into_iter()
        .find(|case| case.name == "recorded_spills")
        .unwrap()
        .runtime;
    assert_eq!(source.source, CACHED_RUNTIME_READ_SOURCE);
    let native_sources = source.observation.snapshot().unwrap().sources.clone();
    let archive = ReadOnlyFixture::capture_selected(
        source,
        rows,
        1,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let replay = own_reports::completed_spills::unpacked(&archive).unwrap();
    let [original] = native_sources.as_slice() else { panic!("expected one native read") };
    let [outcome] = replay.report.sources.as_slice() else { panic!("expected the native read's coverage") };
    assert_eq!(outcome.source, original.source.as_str());
    assert_eq!(outcome.state, SourceState::Collected);
    assert_eq!(replay.report.observed_rows, 1);
}

#[tokio::test]
async fn captured_property_reports_keep_their_words_and_require_the_original_owner() {
    let (source, rows) = crate::capture_fixtures::database_properties::database_properties_evidence(
        crate::capture_fixtures::database_properties::DatabasePropertiesCase::Exact,
    );
    let archive = ReadOnlyFixture::capture_selected(
        source,
        rows,
        1,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let explain = |roster: &Roster| engine_report_in(&archive, roster, own_reports::database_properties::KIND);
    let owner_only = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let owner_only = explain(&owner_only).unwrap();
    let every_engine = explain(&culprit_portable_roster::builtin_roster()).unwrap();
    assert_eq!(serde_json::to_vec(&owner_only).unwrap(), serde_json::to_vec(&every_engine).unwrap());

    let excluded = culprit_portable_roster::builtin_subset(&[]).unwrap();
    let error = explain(&excluded).unwrap_err();
    assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
    assert_eq!(error.message, "Can't tell which database engine this is");
    assert_eq!(error.hint.as_deref(), Some("mssql"));
}

#[tokio::test]
async fn original_observation_checks_native_dataset_and_siblings_before_admission() {
    use culprit_core::retained_synthesis::checks_synthesis::explanations::original_observation_in;
    let (cleanup, cleanup_rows) = crate::capture_fixtures::cleanup::cleanup_evidence(
        crate::capture_fixtures::cleanup::CleanupCase::LocalSnapshotProtector,
    );
    assert_eq!(cleanup.observation.snapshot().unwrap().dataset, SnapshotDataset::Cleanup);
    let failures = crate::capture_fixtures::native_failures::native_failure_evidence_cases();
    let (mysql, mysql_rows) = failures
        .iter()
        .find(|(source, _)| source.target.engine() == culprit_portable_roster::engine_ids::MYSQL)
        .unwrap();
    let (_, mssql_rows) = failures
        .iter()
        .find(|(source, _)| source.target.engine() == culprit_portable_roster::engine_ids::MSSQL)
        .unwrap();
    let full = culprit_portable_roster::builtin_roster();
    let excluding = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();

    for (seq, source, rows, foreign, replace_selected) in
        [(401, &cleanup, &cleanup_rows, &mssql_rows[0], true), (403, mysql, mysql_rows, &mssql_rows[0], false)]
    {
        let archive = |rows| {
            ReadOnlyFixture::capture_selected(
                source.clone(),
                rows,
                seq,
                "2020-01-01T12:00:00Z",
                &[EvidenceFamily::OperationalSamples],
            )
        };
        let valid = archive(rows.clone()).await;
        let valid = valid.verified_original().unwrap();
        let selected = if replace_selected {
            valid
                .records()
                .iter()
                .position(|row| row.row().record.operational().unwrap().source == source_id::OPEN_TRANSACTIONS)
                .unwrap()
        } else {
            0
        };
        original_observation_in(&valid, selected, &full).expect("a matching original can be presented");
        assert_owner_refusal(
            original_observation_in(&valid, selected, &excluding).err().unwrap(),
            &excluding,
            source.target.engine(),
        );

        let selected = &valid.records()[selected].row().record.operational().unwrap().key;
        let mut malformed = rows.clone();
        let position =
            rows.iter().position(|row| (row.operational().unwrap().key == *selected) == replace_selected).unwrap();
        let original_source = malformed[position].operational().unwrap().source.clone();
        malformed[position] = foreign.clone();
        let foreign = foreign.operational().unwrap();
        // Under the source of another read it isn't even a row. Two engines can give a source the same name.
        let renamed =
            culprit_core::Observation::sample(original_source.clone(), foreign.key.clone(), foreign.body.clone());
        assert_eq!(TelemetryRecord::Operational(renamed).is_valid(), original_source == foreign.source);
        // So the capture lists the row's own source, and only its dataset or its engine is wrong.
        let mut source = source.clone();
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
        for coverage in snapshot.sources.iter_mut().filter(|coverage| original_source == coverage.source) {
            coverage.source = foreign.source.as_str().into();
        }
        for row in &mut malformed {
            let TelemetryRecord::Operational(row) = row else { unreachable!() };
            if row.source == original_source {
                row.source = foreign.source.clone();
            }
        }
        use culprit_evidence::analytical::test_support::retained::OriginalRefusal;
        let refusal =
            if replace_selected { OriginalRefusal::UnscopedSample } else { OriginalRefusal::ForeignUnscopedSample };
        let capture = ReadOnlyFixture::capture_selected_for_refusal(
            source.clone(),
            malformed,
            seq,
            "2020-01-01T12:00:00Z",
            &[EvidenceFamily::OperationalSamples],
            refusal,
        )
        .await;
        let original = capture.verified_original().unwrap();
        let key = if replace_selected { &foreign.key } else { selected };
        let selected =
            original.records().iter().position(|row| row.row().record.operational().unwrap().key == *key).unwrap();
        let expected = serde_json::to_value(DeliveryProblem::Integrity.error()).unwrap();
        for roster in [&full, &excluding, &culprit_portable_roster::builtin_subset(&[source.target.engine()]).unwrap()]
        {
            let error = original_observation_in(&original, selected, roster).expect_err("malformed original");
            assert_eq!(serde_json::to_value(error).unwrap(), expected);
        }
    }
}

#[tokio::test]
async fn request_and_task_replay_match_across_the_original_and_operational_views() {
    use culprit_core::retained_synthesis::collected_resources::{engine_report_in, explain_operational_in};
    use culprit_core::{EngineReportKind, LocalCaptureAnalysisKind as Kind, LocalSnapshotReport};
    use culprit_mssql::own_reports::MssqlReportKind;
    let roster = culprit_portable_roster::builtin_roster();
    let cases = crate::capture_fixtures::task_space::task_space_evidence_cases()
        .into_iter()
        .map(|point| (MssqlReportKind::TaskSpace, point))
        .chain(
            crate::capture_fixtures::request_memory::request_memory_evidence_cases()
                .into_iter()
                .map(|point| (MssqlReportKind::RequestMemory, point)),
        );
    for (index, (kind, (source, rows))) in cases.enumerate() {
        let captured = ReadOnlyFixture::capture_selected(
            source,
            rows,
            800 + index as u64,
            "2020-01-01T12:00:00Z",
            &[EvidenceFamily::OperationalSamples],
        )
        .await;
        let kind = EngineReportKind::Mssql(kind);
        let (context, report) = explain_operational_in(&captured, Kind::Engine(kind), &roster).unwrap();
        assert_eq!(context.capture_manifest_sha256, captured.capture_manifest_sha256());
        assert_eq!(context.records.len(), captured.records().len());
        let LocalSnapshotReport::Engine(report) = report else { panic!("unexpected retained report") };
        let archived = engine_report_in(&captured, &roster, kind).unwrap();
        assert_eq!(serde_json::to_value(archived.report).unwrap(), serde_json::to_value(report).unwrap());
    }
}

fn empty_request_memory() -> CollectionDescription {
    crate::capture_fixtures::request_memory::request_memory_evidence_cases()
        .into_iter()
        .find(|(source, rows)| {
            rows.is_empty() && source.observation.snapshot().unwrap().sources[0].state == SourceState::Empty
        })
        .unwrap()
        .0
}

#[tokio::test]
async fn empty_task_and_grant_snapshots_cannot_exchange_native_coverage_sources() {
    use culprit_core::retained_synthesis::collected_resources::{engine_report_in, explain_operational_in};
    use culprit_core::{EngineReportKind, LocalCaptureAnalysisKind as Kind};
    use culprit_mssql::own_reports::MssqlReportKind;
    let roster = culprit_portable_roster::builtin_roster();
    let mut accepted = Vec::new();
    for (kind, cases, foreign) in [
        (
            MssqlReportKind::TaskSpace,
            crate::capture_fixtures::task_space::task_space_evidence_cases(),
            source_id::CURRENT_REQUEST_MEMORY,
        ),
        (
            MssqlReportKind::RequestMemory,
            crate::capture_fixtures::request_memory::request_memory_evidence_cases(),
            culprit_mssql::read_sources::activity::TASK_SPACE.id,
        ),
    ] {
        let kind = EngineReportKind::Mssql(kind);
        for (mut source, rows) in cases.into_iter().filter(|(_, rows)| rows.is_empty()) {
            let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
            assert_ne!(snapshot.sources[0].source, foreign);
            let state = snapshot.sources[0].state;
            snapshot.sources[0].source = foreign.into();
            let capture = ReadOnlyFixture::capture_selected(
                source,
                rows,
                831,
                "2020-01-01T12:00:00Z",
                &[EvidenceFamily::OperationalSamples],
            )
            .await;
            let operational = explain_operational_in(&capture, Kind::Engine(kind), &roster).is_ok();
            let archive = engine_report_in(&capture, &roster, kind).is_ok();
            if operational || archive {
                accepted.push((kind, state, operational, archive));
            }
        }
    }
    assert!(accepted.is_empty(), "wrong source accepted for (dataset, coverage, operational, archive) {accepted:?}");
}

fn reassign_database(source: &mut CollectionDescription, foreign: EngineId) {
    let CollectionTarget::Database(target) = &mut source.target else { panic!("database read") };
    target.engine = foreign.clone();
    if let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition {
        member.engine = foreign;
    }
}

async fn reopen_empty_header(archive: ReadOnlyFixture) -> (EvidenceReader, culprit_core::evidence::CommittedRange) {
    use culprit_core::evidence::ObjectRecoveryReader;
    use culprit_evidence::analytical::indexes::ProjectionIndexes;
    use culprit_evidence::delivery::recovery::reopen;
    use std::sync::Arc;
    let recovery = ObjectRecoveryReader::open(archive.transport(), archive.contract.clone()).await.unwrap();
    let range = reopen(&recovery, &archive.manifest.range_id).await.unwrap();
    let indexes = Arc::new(ProjectionIndexes::new(archive.transport()));
    (EvidenceReader::new(archive.store, indexes), range)
}

fn empty_operational_source(owner: culprit_model::Engine) -> CollectionDescription {
    use culprit_model::{DatabaseIdentity, SourceContinuity};
    if owner.id() == culprit_portable_roster::engine_ids::CLICKHOUSE {
        // ClickHouse requires its declared system table and child source even for a zero-row read.
        return crate::capture_fixtures::clickhouse::clickhouse_repeated_failures(&[]).0;
    }
    let (from, until) = ("2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z");
    let target = if owner.spec().connection.connect.file.is_some() {
        DatabaseIdentity::file(owner.id(), "original", "/original/fixture.db".into())
    } else {
        DatabaseIdentity::server(owner.id(), "original", "original.invalid", 1000, None)
    };
    CollectionDescription {
        target: CollectionTarget::Database(target),
        partition: SourcePartition::Target,
        source: "measured".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: from.into(),
            observed_until: until.into(),
            records: 0,
            sources: vec![StateSourceCoverage::collected("measured".into(), 0)],
        }),
    }
}

#[tokio::test]
async fn empty_operational_headers_keep_their_declared_owner_for_every_installed_engine() {
    for (index, owner) in culprit_portable_roster::builtin_roster().engines().enumerate() {
        let source = empty_operational_source(owner);
        let snapshot = source.observation.snapshot().unwrap();
        let (from, until) = (snapshot.observed_from.as_str(), snapshot.observed_until.as_str());
        let archive = ReadOnlyFixture::capture_at(source.clone(), vec![], 450 + index as u64, from, until).await;
        let (reader, range) = reopen_empty_header(archive).await;
        let metadata = reader.read_metadata(&range, EvidenceReadBudget::default()).await.unwrap();
        assert_eq!(metadata.source(), &source);
        let empty = reader
            .read_capture(&range, &[EvidenceFamily::OperationalSamples], EvidenceReadBudget::default(), None)
            .await
            .unwrap();
        assert!(empty.is_read_complete());
        assert!(empty.records().is_empty());
        assert_eq!(empty.source(), &source);
    }
}

#[tokio::test]
async fn a_mismatched_empty_header_is_refused_before_any_warehouse_row_is_requested() {
    let mut source = empty_request_memory();
    reassign_database(&mut source, culprit_portable_roster::engine_ids::POSTGRES);
    let archive = ReadOnlyFixture::capture_for_foreign_owner_refusal_at(
        source,
        vec![],
        469,
        "2020-01-01T12:00:00Z",
        "2020-01-01T12:00:01Z",
    )
    .await;
    let (reader, range) = reopen_empty_header(archive).await;
    for refusal in [
        reader.read_metadata(&range, EvidenceReadBudget::default()).await.err(),
        reader.read_records(&range, &[], Originals::Every, EvidenceReadBudget::default(), None).await.err(),
        reader
            .read_capture(&range, &[EvidenceFamily::OperationalSamples], EvidenceReadBudget::default(), None)
            .await
            .err(),
    ] {
        let error = refusal.expect("a foreign header is invalid before selecting rows");
        assert_eq!(
            error.diagnostic().and_then(|d| d.locator_in_test()),
            Some("telemetry.export.owner_matches_capture")
        );
    }
}

#[tokio::test]
async fn standalone_empty_failure_and_memory_reports_are_bound_to_the_original_source() {
    use crate::capture_fixtures::own_reports::{memory_failures, request_memory};
    use culprit_core::retained_synthesis::collected_resources::{engine_report_in, native_failures_in};

    let full = culprit_portable_roster::builtin_roster();
    let excluding = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let source = empty_request_memory();
    let archive = |source, rows| {
        ReadOnlyFixture::capture_selected(
            source,
            rows,
            419,
            "2020-01-01T12:00:00Z",
            &[EvidenceFamily::OperationalSamples],
        )
    };
    let empty = archive(source.clone(), vec![]).await;
    let result = request_memory::replayed(&empty);
    assert!(request_memory::only(&result.report).entries.is_empty());
    assert_eq!(result.context.source, source);
    assert_owner_refusal(
        engine_report_in(&empty, &excluding, request_memory::KIND).unwrap_err(),
        &excluding,
        culprit_portable_roster::engine_ids::MSSQL,
    );

    let kind = request_memory::ANALYSIS;
    let local = CapturedRows::<culprit_core::Observation>::reconstruct(&empty.verified_original().unwrap()).unwrap();
    let owner = full.require(&local.as_read().description.target.engine()).unwrap();
    assert!(matches!(
        culprit_core::retained_synthesis::operational_reports::explain_in(kind, &local, owner, &full)
            .unwrap(),
        culprit_core::LocalSnapshotReport::Engine(culprit_core::EngineReport::Mssql(
            culprit_mssql::own_reports::MssqlReport::RequestMemory(report)
        )) if report.entries.is_empty()
    ));
    let refused =
        culprit_core::retained_synthesis::operational_reports::explain_in(kind, &local, owner, &excluding).unwrap_err();
    assert_owner_refusal(refused, &excluding, culprit_portable_roster::engine_ids::MSSQL);
    let mut local = local.into_read();
    reassign_database(&mut local.description, culprit_portable_roster::engine_ids::POSTGRES);
    let foreign = ReadOnlyFixture::capture_selected_for_foreign_owner_refusal(
        local.description,
        vec![],
        419,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let foreign =
        CapturedRows::<culprit_core::Observation>::reconstruct(&foreign.verified_original().unwrap()).unwrap();
    assert_eq!(
        culprit_core::retained_synthesis::operational_reports::explain_in(
            kind,
            &foreign,
            full.require(&foreign.as_read().description.target.engine()).unwrap(),
            &full
        )
        .unwrap_err()
        .detail,
        DeliveryProblem::UnsupportedSchema.error().detail,
    );

    let (memory, _) = crate::capture_fixtures::observations::memory_failure_evidence();
    let (failure, _) = crate::capture_fixtures::native_failures::native_failure_evidence_cases()
        .into_iter()
        .find(|(source, _)| source.target.engine() == culprit_portable_roster::engine_ids::MSSQL)
        .unwrap();
    // How many entries the report has, and which capture it is about.
    type Analyze = fn(&EvidenceCapture, &Roster) -> culprit_model::Result<(usize, CollectionDescription)>;
    let of_memory: Analyze = |capture, roster| {
        let made = engine_report_in(capture, roster, memory_failures::KIND)?;
        Ok((memory_failures::only(&made.report).entries.len(), made.context.source))
    };
    let of_the_log: Analyze = |capture, roster| {
        let made = native_failures_in(capture, roster)?;
        Ok((made.report.entries.len(), made.context.source))
    };
    for (mut source, analyze) in [(memory, of_memory), (failure, of_the_log)] {
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("native read") };
        snapshot.records = 0;
        snapshot.sources[0] = StateSourceCoverage::unavailable(
            snapshot.sources[0].source.clone(),
            culprit_model::error::ErrorCode::PermissionDenied,
            None,
        );
        let empty = archive(source.clone(), vec![]).await;
        assert_eq!(analyze(&empty, &full).unwrap(), (0, source));
        assert_owner_refusal(
            analyze(&empty, &excluding).unwrap_err(),
            &excluding,
            culprit_portable_roster::engine_ids::MSSQL,
        );
    }
}

#[tokio::test]
async fn scoped_blocking_and_cached_plans_bind_the_original_before_interpretation() {
    let (source, rows) =
        crate::capture_fixtures::blocking::blocking_evidence(crate::capture_fixtures::blocking::BlockingCase::Matched);
    let activity = ReadOnlyFixture::capture_selected(
        source,
        rows,
        303,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::ActivityObservations],
    )
    .await;
    let (source, rows) = crate::capture_fixtures::object_definitions::object_definition_retained_input_evidence();
    let cached = ReadOnlyFixture::capture_selected_with_budget(
        source,
        rows,
        304,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::ObjectDefinitions],
        EvidenceReadBudget { recovery_payloads: Some(RecoveryPayloadBudget::default()), ..Default::default() },
    )
    .await;
    use culprit_core::retained_synthesis::collected_resources::{blocking_in, cached_plans_in};
    let full = culprit_portable_roster::builtin_roster();
    let owner = activity.source().target.engine();
    let subset = culprit_portable_roster::builtin_subset(&[owner]).unwrap();
    let owner_only = blocking_in(&activity, &subset).unwrap();
    let every_engine = blocking_in(&activity, &full).unwrap();
    assert_eq!(serde_json::to_vec(&owner_only).unwrap(), serde_json::to_vec(&every_engine).unwrap());
    let owner_only =
        cached_plans_in(&cached, &culprit_portable_roster::builtin_subset(&[cached.source().target.engine()]).unwrap())
            .unwrap();
    assert!(owner_only.report.entries.iter().any(|entry| entry.plan.is_some()));
    let every_engine = cached_plans_in(&cached, &full).unwrap();
    assert_eq!(serde_json::to_vec(&owner_only).unwrap(), serde_json::to_vec(&every_engine).unwrap());

    let excluded = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    assert_owner_refusal(blocking_in(&activity, &excluded).unwrap_err(), &excluded, activity.source().target.engine());
    assert_owner_refusal(cached_plans_in(&cached, &excluded).unwrap_err(), &excluded, cached.source().target.engine());
}

#[tokio::test]
async fn empty_excluded_cached_plan_capture_does_not_return_an_empty_typed_report() {
    let (mut source, _) = crate::capture_fixtures::object_definitions::object_definition_retained_input_evidence();
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
    snapshot.records = 0;
    snapshot.sources = vec![StateSourceCoverage::observed(source.source.clone(), 0, true)];
    let empty = ReadOnlyFixture::capture_selected(
        source,
        vec![],
        415,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::ObjectDefinitions],
    )
    .await;
    use culprit_core::retained_synthesis::collected_resources::cached_plans_in;
    let admitted = cached_plans_in(
        &empty,
        &culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap(),
    )
    .unwrap();
    assert!(admitted.report.entries.is_empty());
    let excluded = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    assert_owner_refusal(
        cached_plans_in(&empty, &excluded).unwrap_err(),
        &excluded,
        culprit_portable_roster::engine_ids::MSSQL,
    );
}

#[tokio::test]
async fn standalone_incident_qualifies_execution_profile_even_without_a_report_or_first_basis() {
    use culprit_core::retained_synthesis::checks_synthesis::explanations::{
        IncidentExplanations, original_observation_in,
    };
    let fixture = crate::capture_fixtures::current_execution_profile::current_execution_profile_fixture(
        crate::capture_fixtures::current_execution_profile::ExecutionProfileCase::Observed,
    );
    let profile = ReadOnlyFixture::capture_selected_with_budget(
        fixture.source,
        vec![fixture.row.record],
        416,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
        EvidenceReadBudget { recovery_payloads: Some(RecoveryPayloadBudget::default()), ..Default::default() },
    )
    .await;
    let original = profile.verified_original().unwrap();
    let reference = original.reference(0).unwrap();
    let answer = fixture
        .focus
        .answer_from_originals(
            &fixture.basis_source,
            &fixture.basis,
            original.source(),
            original.original(),
            &[(&reference, original.records()[0].row())],
        )
        .unwrap();
    assert!(matches!(answer, SourceReadAnswer::Mssql(MssqlAnswer::CurrentExecutionProfile(_))));
    let focus = fixture.focus;
    let mut episode = fixture
        .episode
        .enroll_source_read(focus.clone())
        .unwrap()
        .transition_source_read(&focus, SourceReadStageState::Collecting)
        .unwrap()
        .transition_source_read(&focus, SourceReadStageState::Answered { answer: Box::new(answer) })
        .unwrap();
    episode.report = None;
    let originals: [&NativeProjection<'_>; 1] = [&original];
    let explanations = IncidentExplanations::new(&originals);
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    assert!(!explanations.for_episode_in(&episode, &roster).unwrap().explanation.claims.is_empty());
    let excluding = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let Err(error) = explanations.for_episode_in(&episode, &excluding) else {
        panic!("excluded execution profile was interpreted");
    };
    assert_owner_refusal(error, &excluding, culprit_portable_roster::engine_ids::MSSQL);

    let Err(error) = original_observation_in(&original, original.records().len(), &excluding) else {
        panic!("invalid row position was accepted");
    };
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
}

#[tokio::test]
async fn the_same_registered_read_serves_archive_and_local_reports_even_with_no_native_rows() {
    use crate::capture_fixtures::backup_history::{BackupHistoryCase, backup_history_evidence};
    use crate::capture_fixtures::own_reports;
    use culprit_core::{LocalSnapshotReport, retained_synthesis::collected_resources};

    let roster = culprit_portable_roster::builtin_roster();
    let cases = [BackupHistoryCase::MultipleRecords, BackupHistoryCase::Empty, BackupHistoryCase::PermissionDenied];
    for (index, case) in cases.into_iter().enumerate() {
        let (source, rows) = backup_history_evidence(case);
        let archive = ReadOnlyFixture::capture_selected(
            source,
            rows,
            811 + index as u64,
            "2020-01-01T12:00:00Z",
            &[EvidenceFamily::OperationalSamples],
        )
        .await;
        let selected = own_reports::backup_history::replayed(&archive);
        let kind = own_reports::backup_history::ANALYSIS;
        let (context, report) = collected_resources::explain_operational_in(&archive, kind, &roster).unwrap();
        assert_eq!(report.kind(), kind);
        let LocalSnapshotReport::Engine(registered) = report else { panic!("expected the registered backup report") };
        let reports = [&registered, &selected.report].map(own_reports::backup_history::only);
        assert_eq!(reports[0], reports[1]);
        assert_eq!(serde_json::to_value(context).unwrap(), serde_json::to_value(selected.context).unwrap());

        let unrelated = own_reports::columnstore_rowgroups::ANALYSIS;
        assert!(collected_resources::explain_operational_in(&archive, unrelated, &roster).is_err());
        let unrelated = own_reports::columnstore_rowgroups::KIND;
        assert!(collected_resources::engine_report_in(&archive, &roster, unrelated).is_err());
        let foreign =
            culprit_core::EngineReportKind::Mysql(culprit_mysql_knowledge::own_reports::MysqlReportKind::Galera);
        assert!(collected_resources::engine_report_in(&archive, &roster, foreign).is_err());
    }
}

#[tokio::test]
async fn selected_suspect_pages_keep_their_original_context_and_read_coverage() {
    use crate::capture_fixtures::suspect_pages::SuspectPageHistoryCase;
    for (index, case) in SuspectPageHistoryCase::ALL.into_iter().enumerate() {
        let (source, rows) = crate::capture_fixtures::suspect_pages::suspect_page_history_evidence(case);
        let archive = ReadOnlyFixture::capture_selected(
            source.clone(),
            rows.clone(),
            412 + index as u64,
            "2020-01-01T12:00:00Z",
            &[EvidenceFamily::OperationalSamples],
        )
        .await;
        crate::capture_fixtures::suspect_pages::assert_suspect_page_history_capture(&archive, &source, &rows);
        assert!(matches!(&source.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) }));
        let roster = culprit_portable_roster::builtin_roster();
        let selected = own_reports::suspect_pages::explain(&archive).unwrap();
        let kind = own_reports::suspect_pages::ANALYSIS;
        let (context, report) =
            culprit_core::retained_synthesis::collected_resources::explain_operational_in(&archive, kind, &roster)
                .unwrap();
        let culprit_core::LocalSnapshotReport::Engine(report) = report else { panic!("unexpected selected report") };
        assert_eq!(own_reports::labels(&report), &selected.report);
        assert_eq!(context.capture_manifest_sha256, selected.context.capture_manifest_sha256);
        assert_eq!(context.read_gaps, selected.context.read_gaps);
        assert_eq!(context.metrics, selected.context.metrics);
        assert_eq!(selected.context.source, source);
        assert_eq!(&selected.context.capture, archive.capture());
        assert_eq!(selected.context.records.len(), rows.len());
        let provenance = &selected.report.header.provenance;
        assert_eq!(provenance.engine, culprit_portable_roster::engine_ids::MSSQL);
        assert!(provenance.scan_id.is_none());
        let native = source.observation.snapshot().unwrap();
        assert_eq!(provenance.taken_at, culprit_model::UtcInstant::parse(&native.observed_until).unwrap());
        case.assert_public_section(&serde_json::to_value(&selected.report).unwrap(), archive.is_read_complete());
    }
}

#[tokio::test]
async fn roster_admitted_resource_readers_refuse_excluded_engines() {
    use culprit_core::retained_synthesis::collected_resources::cleanup_in;
    let full = culprit_portable_roster::builtin_roster();
    let sqlite_only = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let mssql_id = culprit_portable_roster::engine_ids::MSSQL;

    let (cleanup_src, cleanup_rows) = crate::capture_fixtures::cleanup::cleanup_evidence(
        crate::capture_fixtures::cleanup::CleanupCase::LocalSnapshotProtector,
    );
    let cleanup_cap = ReadOnlyFixture::capture_selected(
        cleanup_src,
        cleanup_rows,
        950,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    assert!(cleanup_in(&cleanup_cap, &full).is_ok());
    assert_owner_refusal(cleanup_in(&cleanup_cap, &sqlite_only).unwrap_err(), &sqlite_only, mssql_id.clone());

    let (storage_src, storage_rows) =
        crate::capture_fixtures::storage::storage_evidence(crate::capture_fixtures::storage::StorageCase::FileCensus);
    let storage_cap = ReadOnlyFixture::capture_selected(
        storage_src,
        storage_rows,
        951,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let storage = |roster: &Roster| engine_report_in(&storage_cap, roster, own_reports::storage::KIND);
    assert!(storage(&full).is_ok());
    assert_owner_refusal(storage(&sqlite_only).unwrap_err(), &sqlite_only, mssql_id.clone());

    let (clerk_src, clerk_rows) = crate::capture_fixtures::memory_clerks::memory_clerk_evidence(
        crate::capture_fixtures::memory_clerks::MemoryClerkCase::SharedInstance,
    );
    let clerk_cap = ReadOnlyFixture::capture_selected(
        clerk_src,
        clerk_rows,
        952,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    let clerks = |roster: &Roster| engine_report_in(&clerk_cap, roster, own_reports::memory_clerks::KIND);
    assert!(clerks(&full).is_ok());
    assert_owner_refusal(clerks(&sqlite_only).unwrap_err(), &sqlite_only, mssql_id.clone());

    let (spill_src, spill_rows) = crate::capture_fixtures::completed_spills::completed_spill_evidence_cases()
        .into_iter()
        .find(|case| case.name == "recorded_spills")
        .unwrap()
        .runtime;
    let spill_cap = ReadOnlyFixture::capture_selected(
        spill_src,
        spill_rows,
        953,
        "2020-01-01T12:00:00Z",
        &[EvidenceFamily::OperationalSamples],
    )
    .await;
    assert!(own_reports::completed_spills::unpacked_in(&spill_cap, &full).is_ok());
    assert_owner_refusal(
        own_reports::completed_spills::unpacked_in(&spill_cap, &sqlite_only).unwrap_err(),
        &sqlite_only,
        mssql_id,
    );
}
