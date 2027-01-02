use super::*;
use crate::capture_fixtures::clickhouse::{clickhouse_archive_capture, clickhouse_failure_with_family, observed};
use culprit_clickhouse_knowledge::own_conditions::ClickhouseCondition;
use culprit_clickhouse_knowledge::{
    evidence::{
        ClickHouseIncident, ClickHouseMutation, ClickHouseObservation, ClickHouseParts, ClickHousePressureEvent,
        ClickHouseReplica, ClickhouseFact, SCAN_OBSERVATION_SOURCE,
    },
    health::original::ClickHouseOriginalCondition,
};
use culprit_core::evidence::EvidenceCapture;
use culprit_core::telemetry::EngineCondition;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::{
    coverage::StateSourceCoverage,
    derived_diagnosis::{DerivedClaimKind, DerivedParticipantRole},
    plan::DefinitionPayload,
};
use culprit_protocol::{derived_diagnosis::participants::DerivedStatementIdentity, own_rows::Lends};

fn sample(point: ClickHouseObservation) -> TelemetryRecord {
    let source = point.source_name();
    let fact = culprit_clickhouse_knowledge::evidence::ClickhouseFact::Observation(Box::new(point));
    let key = fact.capture_key(source).unwrap();
    TelemetryRecord::Operational(culprit_core::Observation::engine_sample(source, key, fact.into()))
}

#[tokio::test]
async fn retained_failed_insert_yields_an_actionable_finding_from_its_native_row() {
    use culprit_core::retained_synthesis::checks_synthesis::explanations::original_observation_in;

    let (mut source, mut records) = clickhouse_failure_with_family();
    let first = records.remove(0);
    // Five failed inserts of five are just enough for an incident.
    let queries = ["failed-insert", "failed-insert-2", "failed-insert-3", "failed-insert-4", "failed-insert-again"];
    let failed = queries.into_iter().zip(0..).map(|(query, nth)| {
        let mut failed = first.clone();
        let TelemetryRecord::Operational(observation) = &mut failed else { panic!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Clickhouse(
            culprit_clickhouse_knowledge::evidence::ClickhouseFact::Observation(point),
        )) = &mut observation.body
        else {
            panic!()
        };
        let ClickHouseObservation::Failure(failure) = point.as_mut() else { panic!() };
        failure.query_id = query.into();
        failure.ended_us += 1000 * nth;
        let counted = culprit_clickhouse_knowledge::evidence::ClickHouseCountedFailures { failures: 5, runs: 5 };
        failure.counted = Some(counted);
        observation.key = point.identity().key().unwrap();
        failed
    });
    records.splice(0..0, failed.collect::<Vec<_>>());
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut source.observation else {
        panic!()
    };
    header.records += 4;
    header.sources[0].records += 4;
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::CLICKHOUSE]).unwrap();
    let mut scan: culprit_core::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/clickhouse-demo.json")).unwrap();
    scan.identity = source.target.database().cloned();
    scan.server.database = scan.identity.as_ref().unwrap().database.clone();
    scan.observations.retain(|row| Lends::<ClickhouseFact>::lend(row).is_none());
    let points = records.iter().filter_map(observed).cloned();
    scan.observations.extend(points.map(|point| {
        let fact = ClickhouseFact::Observation(Box::new(point));
        culprit_core::Observation::server(SCAN_OBSERVATION_SOURCE, culprit_core::ObservationBody::Engine(fact.into()))
    }));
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
    assert_eq!(retained.inputs.len(), 5);
    assert!(retained.finding.summary.contains("the statement failed this way in 5 of its 5 runs"));
    assert!(retained.finding.summary.contains("TOO_MANY_PARTS"));
    assert!(retained.finding.fix.is_some());
    let live = scan_report.findings.iter().find(|row| row.id == retained.finding.id).unwrap();
    assert!(live.summary.contains("the statement failed this way in 5 of its 5 runs"));
    assert!(live.summary.contains("TOO_MANY_PARTS"));
    assert!(live.summary.contains("failed-insert-again"));
    assert!(live.summary.contains("node-a") && live.summary.contains("sales"));
    assert_eq!(retained.finding.summary, live.summary);
    assert_eq!(live.verify.len(), 1);
    assert!(live.verify[0].contains("node-a"));
    assert_eq!(retained.finding.verify, live.verify);
    let portable = portable.listed.iter().find(|row| row.id == retained.finding.id).unwrap();
    assert_eq!(portable.summary, live.summary);
    assert_eq!(portable.title, live.title);
    assert_eq!(portable.impact.score, live.impact.score);
    assert_eq!(portable.verify, live.verify);
    let [failed] = &retained.case.participants.entries[..] else { panic!("{:?}", retained.case.participants) };
    let is = |role| failed.is(role);
    assert!(is(DerivedParticipantRole::Affected) && !is(DerivedParticipantRole::Contributor), "it met too many parts");
    let [known] = &failed.statements[..] else { panic!("{failed:?}") };
    let Some(DerivedStatementIdentity::QueryHistory(query) | DerivedStatementIdentity::StatementCounters(query)) =
        &known.statement().identity
    else {
        panic!("{known:?}")
    };
    assert_eq!(query.query_id, "941122");
    assert!(
        matches!(&known.statement().sql, DefinitionPayload::Available{text,..} if text == "INSERT INTO sales.orders VALUES (?)")
    );
    let [failure, definition] = &failed.evidence[..] else {
        panic!("the failure and its family: {:?}", failed.evidence)
    };
    assert!(retained.inputs.contains(failure) && !retained.inputs.contains(definition));

    let original = capture.verified_original().unwrap();
    let position = original
        .records()
        .iter()
        .position(|row| {
            matches!(observed(&row.row().record), Some(ClickHouseObservation::Failure(row))
            if row.query_id == "failed-insert")
        })
        .unwrap();
    let explanation = original_observation_in(&original, position, &roster).unwrap();
    let [(DerivedClaimKind::Observed, message), (DerivedClaimKind::Observed, writer)] = &explanation.claims[..] else {
        panic!("{:?}", explanation.claims)
    };
    let made = "Runs of statement 941122 that wrote to this table: 2. Each one made at least one part, \
                unless the server collected small inserts first.";
    assert_eq!(writer.render(), made, "the table has too many parts");
    let mechanism = message.render();
    assert!(mechanism.contains("TOO_MANY_PARTS"));
    assert!(message.is_translatable());
    assert!(explanation.verify.as_ref().unwrap().render().contains("node-a"));
    let [context] = explanation.context_evidence.as_slice() else { panic!("one family from the same capture") };
    assert_eq!(context.reference.as_ref(), Some(definition));
    assert!(context.label.contains(&query.query_id), "{}", context.label);
    assert_eq!(context.capture, original.reference(position).unwrap().capture_ref());
    let excluded = culprit_portable_roster::builtin_subset(&[]).unwrap();
    let refused = original_observation_in(&original, position, &excluded).err().unwrap();
    let expected = excluded.require(&culprit_portable_roster::engine_ids::CLICKHOUSE).unwrap_err();
    assert_eq!((refused.code, refused.message, refused.hint), (expected.code, expected.message, expected.hint));
}

#[tokio::test]
async fn each_execution_pressure_finding_links_to_its_exact_archived_counter() {
    let (source, records) = clickhouse_archive_capture();
    let fixture = Fixture::new(source, records).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let diagnosis = synthesize(&capture);
    let original = capture.verified_original().unwrap();
    let mut verified = 0;
    for (position, stored) in original.records().iter().enumerate() {
        let Some(point @ ClickHouseObservation::ExecutionPressure(pressure)) = observed(&stored.row().record) else {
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
        assert!(finding.finding.summary.contains(pressure.event.native_name()));
        assert_eq!(finding.finding.summary, original_summary);
        assert!(finding.finding.fix.is_some());
        verified += 1;
    }
    assert_eq!(verified, ClickHousePressureEvent::ALL.len());
}

#[tokio::test]
async fn retained_clickhouse_object_findings_name_their_objects_and_hide_a_part() {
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
            read_seconds: 0,
            readonly_start_seconds: None,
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
        records.push(sample(point));
        header.sources.push(StateSourceCoverage::collected(name.into(), 1));
        header.records += 1;
    }
    let fixture = Fixture::new(source, records).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let diagnosis = synthesize(&capture);
    let original = capture.verified_original().unwrap();
    let mut verified = 0;
    for (position, stored) in original.records().iter().enumerate() {
        let Some(point) = observed(&stored.row().record) else { continue };
        let (table, names) = match point {
            ClickHouseObservation::ViewEvent(_) => ("rollup", ["sales.daily", "view-insert"]),
            ClickHouseObservation::Replica(_) => ("orders", ["node-a", "private-replica"]),
            ClickHouseObservation::Mutation(_) => ("events", ["node-a", "private-mutation"]),
            _ => continue,
        };
        let reference = original.reference(position).unwrap();
        let row = diagnosis
            .findings
            .iter()
            .find(|row| row.inputs.as_slice() == std::slice::from_ref(&reference))
            .expect("one supporting native observation");
        assert_eq!(row.finding.summary, point.summary());
        for name in names.into_iter().chain(["sales"]) {
            assert!(row.finding.summary.contains(name), "{}", row.finding.summary);
        }
        assert_eq!(row.finding.subject.name, format!("sales.{table}"));
        // A part is named after the partition's value.
        assert!(!serde_json::to_string(&row.finding).unwrap().contains("private-part"));
        verified += 1;
    }
    assert_eq!(verified, 3);
}

#[tokio::test]
async fn retained_clickhouse_explanation_caps_context_in_original_receipt_order() {
    use culprit_core::retained_synthesis::checks_synthesis::explanations::original_observation_in;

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
        records.push(sample(point));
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
        .position(|row| matches!(observed(&row.row().record), Some(ClickHouseObservation::Failure(_))))
        .unwrap();
    let expected = original
        .records()
        .iter()
        .enumerate()
        .filter_map(|(position, row)| {
            let Some(ClickHouseObservation::Parts(parts)) = observed(&row.row().record) else {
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
            condition: DiagnosticOriginalCondition::Engine(EngineCondition::Clickhouse(ClickhouseCondition::Recorded(
                ClickHouseOriginalCondition { incident: ClickHouseIncident::PartsLimit, .. }
            ))),
            ..
        }
    ));
    assert!(references.contains(&episode.first));
    assert_eq!(episode.first, episode.latest);
    assert!(matches!(&episode.report, Some(DiagnosticReport::OriginalObservation{peers,..}) if peers.len()==4));
}
