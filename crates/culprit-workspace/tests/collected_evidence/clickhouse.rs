use super::*;
use crate::capture_fixtures::clickhouse::clickhouse_archive_capture;
use crate::capture_fixtures::clickhouse::clickhouse_failure_with_family;
use culprit_clickhouse_knowledge::{
    evidence::{
        ClickHouseIncident, ClickHouseMutation, ClickHouseObservation, ClickHouseParts, ClickHousePressureEvent,
        ClickHouseReplica,
    },
    health::original::ClickHouseOriginalCondition,
};
use culprit_core::evidence::EvidenceCapture;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::{coverage::StateSourceCoverage, plan::DefinitionPayload};

#[tokio::test]
async fn retained_failed_insert_yields_an_actionable_finding_from_its_native_row() {
    use culprit_core::retained_synthesis::checks_synthesis::explanations::original_observation_in;
    use culprit_evidence::original_projection::OriginalProjection;

    let (mut source, mut records) = clickhouse_failure_with_family();
    let mut repeated = records[0].clone();
    let TelemetryRecord::Operational(observation) = &mut repeated else { panic!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(
        culprit_clickhouse_knowledge::evidence::ClickhouseFact::Observation(point),
    )) = &mut observation.body
    else {
        panic!()
    };
    let ClickHouseObservation::Failure(failure) = point.as_mut() else { panic!() };
    failure.query_id = "failed-insert-again".into();
    failure.ended_us += 1000;
    observation.key = point.identity().key().unwrap();
    records.push(repeated);
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut source.observation else {
        panic!()
    };
    header.records += 1;
    header.sources[0].records += 1;
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::CLICKHOUSE]).unwrap();
    let mut scan: culprit_core::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/clickhouse-demo.json")).unwrap();
    scan.identity = source.target.database().cloned();
    scan.server.database = scan.identity.as_ref().unwrap().database.clone();
    culprit_core::facts::clickhouse::set_observations(
        &mut scan,
        records.iter().filter_map(TelemetryRecord::clickhouse_observation).cloned().collect(),
    );
    let owner = roster.require(&culprit_portable_roster::engine_ids::CLICKHOUSE).unwrap();
    let portable = culprit_core::analysis::analyze_portable_snapshot(
        culprit_core::ResolvedSnapshot::open(&scan, &roster, owner).unwrap(),
        Default::default(),
        &[],
    )
    .unwrap();
    let scan_report = culprit_core::analysis::Pipeline::builtin().run_admitted(scan, &roster, owner).unwrap();

    let fixture = Fixture::new(source, records).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    verify_incident_journal(&capture);
    let diagnosis = synthesize(&capture);
    let retained = diagnosis
        .findings
        .iter()
        .find(|row| row.finding.check == "clickhouse-health")
        .expect("retained ClickHouse failure");
    assert_eq!(retained.inputs.len(), 2);
    assert!(retained.finding.summary.contains("2 observations"));
    assert!(retained.finding.summary.contains("TOO_MANY_PARTS"));
    assert!(retained.finding.fix.is_some());
    let live = scan_report.findings.iter().find(|row| row.id == retained.finding.id).unwrap();
    assert!(live.summary.contains("2 observations"));
    assert!(live.summary.contains("TOO_MANY_PARTS"));
    assert!(live.summary.contains("failed-insert-again"));
    assert!(live.summary.contains("node-a") && live.summary.contains("sales"));
    let withheld = culprit_model::REDACTED_PLACEHOLDER;
    let expected_summary =
        live.summary.replace("node-a", withheld).replace("failed-insert-again", withheld).replace("sales", withheld);
    assert_eq!(retained.finding.summary, expected_summary);
    assert_eq!(live.verify.len(), 1);
    assert!(live.verify[0].contains("node-a"));
    assert_eq!(retained.finding.verify, [live.verify[0].replace("node-a", withheld)]);
    let wire = serde_json::to_string(&retained.finding).unwrap();
    for private in ["node-a", "failed-insert", "sales"] {
        assert!(!wire.contains(private), "retained finding exposed {private}");
    }
    let portable = portable.iter().find(|row| row.id == retained.finding.id).unwrap();
    assert_eq!(portable.summary, live.summary);
    assert_eq!(portable.title, live.title);
    assert_eq!(portable.impact.score, live.impact.score);
    assert_eq!(portable.verify, live.verify);
    let query = retained.query.as_ref().expect("associated family from the same capture");
    assert_eq!(query.identity.query_id, "941122");
    assert!(matches!(&query.sql, DefinitionPayload::Available{text,..} if text == "INSERT INTO ….orders VALUES (?)"));

    let original = capture.verified_original().unwrap();
    let position = original
        .records()
        .iter()
        .position(|row| {
            matches!(row.row().record.clickhouse_observation(), Some(ClickHouseObservation::Failure(row))
            if row.query_id == "failed-insert")
        })
        .unwrap();
    let explanation = original_observation_in(&original, position, &roster).unwrap();
    let message = explanation.mechanism.as_ref().unwrap();
    let mechanism = message.render();
    assert!(mechanism.contains("TOO_MANY_PARTS"));
    assert!(message.is_translatable());
    let wire = serde_json::to_string(message).unwrap();
    let verification = explanation.verify.as_ref().unwrap().render();
    for marker in ["node-a", "failed-insert", "sales"] {
        assert!(!mechanism.contains(marker), "{mechanism}");
        assert!(!verification.contains(marker), "{verification}");
        assert!(!wire.contains(marker), "{wire}");
    }
    let [context] = explanation.context_evidence.as_slice() else { panic!("one family from the same capture") };
    assert_eq!(context.reference.as_ref(), Some(&query.reference));
    assert!(!context.label.contains(&query.identity.query_id), "{}", context.label);
    assert!(context.label.contains(withheld), "{}", context.label);
    assert_eq!(context.capture, original.reference(position).unwrap().capture_ref());
    let excluded = culprit_portable_roster::builtin_subset(&[]).unwrap();
    let refused = original_observation_in(&original, position, &excluded).err().unwrap();
    let expected = excluded.require(&culprit_portable_roster::engine_ids::CLICKHOUSE).unwrap_err();
    assert_eq!((refused.code, refused.message, refused.hint), (expected.code, expected.message, expected.hint));
}

#[tokio::test]
async fn each_execution_pressure_finding_links_to_its_exact_archived_counter() {
    use culprit_evidence::original_projection::OriginalProjection;
    let (source, records) = clickhouse_archive_capture();
    let fixture = Fixture::new(source, records).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let diagnosis = synthesize(&capture);
    let original = capture.verified_original().unwrap();
    let mut verified = 0;
    for (position, stored) in original.records().iter().enumerate() {
        let Some(point @ ClickHouseObservation::ExecutionPressure(pressure)) =
            stored.row().record.clickhouse_observation()
        else {
            continue;
        };
        let reference = original.reference(position).unwrap();
        let finding = diagnosis
            .findings
            .iter()
            .find(|finding| finding.inputs.as_slice() == std::slice::from_ref(&reference))
            .expect("archived pressure finding must cite its own native record");
        let original_summary = point.summary();
        assert!(original_summary.contains(&pressure.request.query_id));
        assert!(original_summary.contains(&pressure.request.node));
        let withheld = culprit_model::REDACTED_PLACEHOLDER;
        let expected =
            original_summary.replace(&pressure.request.query_id, withheld).replace(&pressure.request.node, withheld);
        assert!(finding.finding.summary.contains(pressure.event.native_name()));
        assert_eq!(finding.finding.summary, expected);
        let wire = serde_json::to_string(&finding.finding).unwrap();
        assert!(!wire.contains(&pressure.request.query_id));
        assert!(!wire.contains(&pressure.request.node));
        assert!(finding.finding.fix.is_some());
        verified += 1;
    }
    assert_eq!(verified, ClickHousePressureEvent::ALL.len());
}

#[tokio::test]
async fn retained_clickhouse_object_findings_keep_their_evidence_without_private_labels() {
    use culprit_evidence::original_projection::OriginalProjection;

    let (mut source, mut records) = crate::capture_fixtures::clickhouse::clickhouse_incident_capture();
    let SourceObservation::Snapshot { snapshot: header, .. } = &mut source.observation else { panic!() };
    for point in [
        ClickHouseObservation::Replica(ClickHouseReplica {
            node: "node-a".into(),
            database: "sales".into(),
            table: "orders".into(),
            replica_name: "private-replica".into(),
            is_readonly: 0,
            is_session_expired: 0,
            queue_size: 11,
            oldest_seconds: 900,
            absolute_delay: 540,
        }),
        ClickHouseObservation::Mutation(ClickHouseMutation {
            node: "node-a".into(),
            database: "sales".into(),
            table: "events".into(),
            mutation_id: "private-mutation".into(),
            created_seconds: 1735732720,
            parts_to_do: 3,
            latest_failed_part: "private-part".into(),
            last_failure_seconds: 1735732800,
        }),
    ] {
        let name = point.source_name();
        let row = culprit_core::facts::clickhouse::capture_observation(
            name,
            culprit_clickhouse_knowledge::evidence::ClickhouseFact::Observation(Box::new(point)),
        )
        .unwrap();
        records.push(TelemetryRecord::Operational(row));
        header.sources.push(StateSourceCoverage::collected(name.into(), 1));
        header.records += 1;
    }
    let fixture = Fixture::new(source, records).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let diagnosis = synthesize(&capture);
    let original = capture.verified_original().unwrap();
    let withheld = culprit_model::REDACTED_PLACEHOLDER;
    let mut verified = 0;
    for (position, stored) in original.records().iter().enumerate() {
        let Some(point) = stored.row().record.clickhouse_observation() else { continue };
        let (table, private, expected) = match point {
            ClickHouseObservation::ViewEvent(_) => (
                "rollup",
                "view-insert",
                culprit_model::t!(
                    "provider.clickhouse.view_summary",
                    view = "….rollup",
                    destination = "….daily",
                    duration = culprit_model::format::duration(2.0),
                    request = withheld,
                    code = culprit_model::format::count(6.0)
                ),
            ),
            ClickHouseObservation::Replica(_) => (
                "orders",
                "private-replica",
                culprit_model::t!(
                    "provider.clickhouse.replica_summary",
                    node = withheld,
                    table = "….orders",
                    replica = withheld,
                    tasks = culprit_model::format::count(11.0),
                    lag = culprit_model::format::duration(540_000.0)
                ),
            ),
            ClickHouseObservation::Mutation(_) => (
                "events",
                "private-mutation",
                culprit_model::t!(
                    "provider.clickhouse.table_summary",
                    node = withheld,
                    table = "events",
                    database = withheld,
                    record = withheld
                ),
            ),
            _ => continue,
        };
        let reference = original.reference(position).unwrap();
        let row = diagnosis
            .findings
            .iter()
            .find(|row| row.inputs.as_slice() == std::slice::from_ref(&reference))
            .expect("one supporting native observation");
        let raw = point.summary();
        assert!(raw.contains(private) && raw.contains("sales"));
        assert_eq!(row.finding.summary, expected);
        assert_eq!(row.finding.subject.name, format!("….{table}"));
        let wire = serde_json::to_string(&row.finding).unwrap();
        for marker in ["sales", "node-a", private, "private-part"] {
            assert!(!wire.contains(marker), "retained object finding exposed {marker}");
        }
        verified += 1;
    }
    assert_eq!(verified, 3);
}

#[tokio::test]
async fn retained_clickhouse_explanation_caps_context_in_original_receipt_order() {
    use culprit_core::retained_synthesis::checks_synthesis::explanations::original_observation_in;
    use culprit_evidence::original_projection::OriginalProjection;

    let (mut source, failure) = crate::capture_fixtures::clickhouse::clickhouse_failure();
    let mut records = vec![failure];
    let mut context_source = None;
    // Collect one unrelated table first, then seven distinct observations of the affected table.
    for partition in 0..8 {
        let point = ClickHouseObservation::Parts(ClickHouseParts {
            node: "node-a".into(),
            database: "sales".into(),
            table: if partition == 0 { "unrelated" } else { "orders" }.into(),
            partition_id: format!("private-partition-{partition}"),
            active_parts: 1,
            total_rows: 1,
            bytes_on_disk: 1024,
        });
        context_source = Some(point.source_name());
        let row = culprit_core::facts::clickhouse::capture_observation(
            point.source_name(),
            culprit_clickhouse_knowledge::evidence::ClickhouseFact::Observation(Box::new(point)),
        )
        .unwrap();
        records.push(TelemetryRecord::Operational(row));
    }
    let SourceObservation::Snapshot { snapshot: header, .. } = &mut source.observation else { panic!() };
    header.sources.push(StateSourceCoverage::collected(context_source.unwrap().into(), 8));
    header.records = 9;
    let fixture = Fixture::new(source, records).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let original = capture.verified_original().unwrap();
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::CLICKHOUSE]).unwrap();
    let selected = original
        .records()
        .iter()
        .position(|row| matches!(row.row().record.clickhouse_observation(), Some(ClickHouseObservation::Failure(_))))
        .unwrap();
    let expected = original
        .records()
        .iter()
        .enumerate()
        .filter_map(|(position, row)| {
            let Some(ClickHouseObservation::Parts(parts)) = row.row().record.clickhouse_observation() else {
                return None;
            };
            (parts.table == "orders").then(|| original.reference(position).unwrap())
        })
        .collect::<Vec<_>>();
    assert_eq!(expected.len(), 7);
    let explanation = original_observation_in(&original, selected, &roster).unwrap();
    let references =
        explanation.context_evidence.iter().map(|context| context.reference.as_ref().unwrap()).collect::<Vec<_>>();
    assert_eq!(references, expected[..6].iter().collect::<Vec<_>>());
    for context in &explanation.context_evidence {
        assert!(!context.label.contains("unrelated"));
        assert!(!context.label.contains("private-partition"), "{}", context.label);
        assert!(context.label.contains("orders"), "{}", context.label);
        assert!(context.label.contains(culprit_model::REDACTED_PLACEHOLDER), "{}", context.label);
        assert!(context.label.contains("1 active parts"), "{}", context.label);
    }
}

fn synthesize(capture: &EvidenceCapture) -> culprit_core::DerivedDiagnosis {
    let pipeline = std::sync::Arc::new(culprit_core::analysis::Pipeline::builtin());
    let synth = culprit_workspace::ChecksSynthesizer::new_in(
        pipeline,
        "clickhouse-test",
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let display = culprit_model::derived_diagnosis::DerivedDisplayContext {
        connection_alias: "sales".into(),
        environment: None,
        database_name: Some("sales".into()),
    };
    synth.synthesize_captures(capture, &[], "2025-01-01T12:02:00Z", &display).unwrap()
}

fn verify_incident_journal(capture: &EvidenceCapture) {
    use culprit_evidence::original_projection::OriginalProjection;
    let original = capture.verified_original().unwrap();
    let references = (0..original.records().len()).map(|index| original.reference(index).unwrap()).collect::<Vec<_>>();
    let rows = original
        .records()
        .iter()
        .zip(&references)
        .map(|(row, reference)| DiagnosticOriginalRow { reference, record: &row.row().record })
        .collect::<Vec<_>>();
    let update =
        observe_diagnostic_original(original.source(), original.original(), &rows, None, &[], "2025-01-01T12:02:00Z")
            .unwrap();
    assert_eq!(update.revisions.len(), 1);
    let episode = &update.revisions[0].episode;
    assert!(matches!(
        episode.signal,
        DiagnosticSignal::OriginalObservation {
            condition: DiagnosticOriginalCondition::ClickHouse(ClickHouseOriginalCondition {
                incident: ClickHouseIncident::PartsLimit,
                ..
            }),
            ..
        }
    ));
    assert!(references.contains(&episode.first));
    assert_eq!(episode.first, episode.latest);
    assert!(matches!(&episode.report, Some(DiagnosticReport::OriginalObservation{peers,..}) if peers.len()==1));
}
