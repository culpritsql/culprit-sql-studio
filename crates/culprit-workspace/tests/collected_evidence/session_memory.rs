use super::fixture::Fixture;
use crate::capture_fixtures::session_memory::session_memory_evidence_cases;
use culprit_core::{
    EngineReport, EngineReportKind, SnapshotDraft as Snapshot, collected_resource_analysis::CollectedResourceAnalysis,
    evidence::EvidenceCapture, telemetry::*,
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceGapReason;
use culprit_model::coverage::{SourceOutcome, SourceState};
use culprit_model::{
    error_detail::DeliveryProblem, identity::SharedResourceKind, reports::memory_participants::MemoryParticipantsReport,
};
use culprit_mysql_knowledge::{
    own_reports::{MysqlReport, MysqlReportKind},
    session_memory::{SessionMemoryObservation, SessionMemorySnapshot},
};
use culprit_protocol::declared_reads::ReadRow;
use culprit_protocol::{CollectionTarget, TelemetryStream};
use culprit_workspace::collected_resources;

fn session_memory(
    capture: &EvidenceCapture,
) -> culprit_model::Result<CollectedResourceAnalysis<MemoryParticipantsReport>> {
    let kind = EngineReportKind::Mysql(MysqlReportKind::SessionMemory);
    let read = collected_resources::engine_report_in(capture, &culprit_portable_roster::builtin_roster(), kind)?;
    let EngineReport::Mysql(MysqlReport::SessionMemory(report)) = read.report else { panic!("another report") };
    Ok(CollectedResourceAnalysis { context: read.context, report: *report })
}

fn observations(rows: &[TelemetryRecord]) -> Vec<&SessionMemoryObservation> {
    rows.iter()
        .map(|row| {
            let TelemetryRecord::Operational(culprit_core::Observation {
                body:
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
                        culprit_mysql_knowledge::facts::MysqlFact::SessionMemory(observation),
                    )),
                ..
            }) = row
            else {
                panic!("session allocation fixture")
            };
            observation.as_ref()
        })
        .collect()
}

fn scan(source: &CollectionDescription, rows: &[TelemetryRecord]) -> Snapshot {
    let mut scan =
        serde_json::from_str::<culprit_core::Report>(include_str!("../../../../fixtures/mysql-demo.report.json"))
            .unwrap()
            .snapshot;
    let CollectionTarget::Shared(resource) = &source.target else { panic!("shared native instance") };
    let SourceObservation::Snapshot { snapshot: native, header: None, scope: None } = &source.observation else {
        panic!("native read bounds")
    };
    let coverage = &native.sources[0];
    scan.sources.retain(|source| source.source.as_str() != coverage.source);
    scan.sources.push(SourceOutcome {
        source: culprit_model::SourceId::parse(&coverage.source).expect("a valid source identifier"),
        state: coverage.state,
        reason: None,
    });
    culprit_mysql_knowledge::facts::scan::set_session_memory(
        &mut scan,
        Some(SessionMemorySnapshot {
            source: coverage.source.clone(),
            observed_from: native.observed_from.clone(),
            observed_until: native.observed_until.clone(),
            resource: resource.clone(),
            observations: observations(rows).into_iter().cloned().collect(),
        }),
    )
    .unwrap();
    scan
}

#[tokio::test]
async fn authenticated_session_allocations_reuse_scan_views_without_an_allocating_query_or_database() {
    for (source, rows) in session_memory_evidence_cases() {
        let scanned = {
            let snapshot = scan(&source, &rows);
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .sections;
        let mut own = scanned.engine_reports();
        let Some(EngineReport::Mysql(MysqlReport::SessionMemory(expected))) = own.next() else {
            panic!("another report")
        };
        assert!(own.next().is_none(), "a scan reports its sessions once");
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert!(capture.is_read_complete(), "{:?}", capture.gaps());
        let result = session_memory(&capture).unwrap();
        assert_eq!(result.report, **expected);
        assert_eq!(result.context.source, source);
        assert!(result.context.source.target.database().is_none());
        assert_eq!(result.context.records.len(), rows.len());
        for row in &rows {
            let expected = ExportedRecord::new(&source, capture.capture(), row.clone()).unwrap();
            assert!(result.context.records.iter().any(|actual| actual.row == expected));
        }
        let report = serde_json::to_string(&result.report).unwrap();
        assert!(!report.contains("context-only-other-db") && !report.contains("context-only-native-digest"));
    }
}

#[tokio::test]
async fn native_allocation_and_current_event_clocks_stay_distinct_and_unknown_context_is_not_filled() {
    let (source, rows) = session_memory_evidence_cases().remove(0);
    let fixture = Fixture::new(source, rows).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let result = session_memory(&capture).unwrap();
    let actual = result.context.records.iter().map(|row| &row.row.record).cloned().collect::<Vec<_>>();
    let native = observations(&actual);
    let associated = native.iter().find(|row| row.current_context.is_some()).unwrap();
    assert_ne!(associated.observed_at, associated.current_context.as_ref().unwrap().observed_at);
    assert_eq!(associated.current_bytes.as_deref(), Some("18446744073709551615"));
    let unassociated = native.iter().find(|row| row.current_context.is_none()).unwrap();
    assert_eq!(unassociated.current_bytes.as_deref(), Some("0"));
    let entry =
        result.report.entries.iter().find(|entry| entry.observation_key == unassociated.key().unwrap()).unwrap();
    assert!(entry.explanation.contains(&culprit_model::t!("view.session_memory.context.unavailable")));
}

#[tokio::test]
async fn archived_session_row_loss_does_not_rewrite_native_source_state_or_hide_its_context() {
    let (source, rows) = session_memory_evidence_cases().remove(0);
    let fixture = Fixture::new(source, rows).await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let result = session_memory(&capture).unwrap();
    assert_eq!(result.report.source_state, Some(SourceState::Partial));
    assert_eq!(result.report.entries.len(), 1);
    assert!(result.report.source_reason.is_some());
    assert!(result.context.read_gaps.iter().any(|gap| gap.reason == EvidenceGapReason::MissingRows));
    assert_eq!(result.context.source.observation.snapshot().unwrap().sources[0].state, SourceState::Collected);
    fixture.unpublish();
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let result = session_memory(&capture).unwrap();
    assert!(result.report.entries.is_empty());
    assert_eq!(result.context.read_gaps[0].reason, EvidenceGapReason::NotPublished);
}

#[tokio::test]
async fn conflicting_session_scope_family_and_independent_clock_bounds_are_rejected() {
    for shape in
        ["database-target", "pool-target", "instance", "dataset", "allocation-clock", "context-clock", "wrong-family"]
    {
        let (mut source, mut rows) = session_memory_evidence_cases().remove(0);
        let TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
                    culprit_mysql_knowledge::facts::MysqlFact::SessionMemory(row),
                )),
            ..
        }) = &mut rows[0]
        else {
            panic!()
        };
        match shape {
            "database-target" => {
                source.target = culprit_model::identity::DatabaseIdentity::server(
                    culprit_portable_roster::engine_ids::MYSQL,
                    "context-only-other-db",
                    "fixture.invalid",
                    3306,
                    None,
                )
                .into()
            }
            "instance" => {
                let CollectionTarget::Shared(resource) = &mut source.target else { panic!() };
                resource.native.id = "aaaaaaaa-bbbb-cccc-dddd-ffffffffffff".into();
            }
            "pool-target" => {
                let CollectionTarget::Shared(resource) = &mut source.target else { panic!() };
                resource.kind = SharedResourceKind::Pool;
            }
            "dataset" => {
                let SourceObservation::Snapshot { snapshot: native, header: None, scope: None } =
                    &mut source.observation
                else {
                    panic!()
                };
                native.dataset = SnapshotDataset::Operational;
            }
            "allocation-clock" => row.observed_at = "2020-01-01T12:00:02Z".into(),
            "context-clock" => row.current_context.as_mut().unwrap().observed_at = "2020-01-01T12:00:02Z".into(),
            "wrong-family" => {}
            _ => unreachable!(),
        }
        let capture = if shape == "wrong-family" {
            Fixture::new(source, rows).await.read_families(&[EvidenceFamily::ResourceSamples]).await
        } else {
            Fixture::read_after_refusal(
                source,
                rows,
                EvidenceFamily::OperationalSamples,
                culprit_evidence::analytical::test_support::retained::OriginalRefusal::UnscopedSample,
            )
            .await
        };
        let error = session_memory(&capture).unwrap_err();
        let problem = if matches!(shape, "instance" | "allocation-clock" | "context-clock") {
            DeliveryProblem::Integrity
        } else {
            DeliveryProblem::UnsupportedSchema
        };
        assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(problem)), "{shape}");
    }
}
