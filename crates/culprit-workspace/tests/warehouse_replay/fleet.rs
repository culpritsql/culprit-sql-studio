use super::*;
use crate::capture_fixtures::ReadOnlyFixture;
use crate::capture_fixtures::derived_diagnoses::{derived_diagnosis_evidence_cases, derived_diagnosis_output};
use crate::common::waits;
use culprit_core::telemetry::*;
use culprit_evidence::analytical::evidence::EvidenceReader;
use culprit_evidence::analytical::indexes::ProjectionIndexes;
use culprit_model::{
    Roster,
    derived_diagnosis::{DerivedOutputCoverage, EvidenceUse},
    error::ErrorDetail,
    error_detail::DeliveryProblem,
    identity::DatabaseIdentity,
};
use culprit_protocol::derived_diagnosis::DerivedLeftOut;
use culprit_protocol::{
    CollectionTarget, DamagedRows, TelemetryStream, WarehouseFleetFilter, WarehouseFleetFreshness, WarehouseFleetGap,
    WarehouseFleetReport, WarehouseFleetRequest, WarehouseFleetRow, WarehouseFleetRowFacts,
};
use std::sync::Arc;

mod manifests;
mod open_incidents;

fn service(fixture: &ReadOnlyFixture, roster: Roster) -> EvidenceService {
    let transport = fixture.transport();
    EvidenceService::from_test_reader(
        Arc::new(roster),
        fixture.contract.clone(),
        transport.clone(),
        EvidenceReader::new(fixture.store.clone(), Arc::new(ProjectionIndexes::new(transport))),
    )
}

#[tokio::test]
async fn a_damaged_analysis_is_named_and_the_other_database_is_still_listed_and_admitted() {
    let (source, records) = derived_diagnosis_evidence_cases().remove(0);
    let later_id = source.target.telemetry_id().unwrap();
    let mut earlier = waits("boundary:warehouse", &"a".repeat(64), 880_011, true, true).manifest.source;
    earlier.target = (0..256)
        .map(|index| {
            CollectionTarget::Database(DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::MSSQL,
                &format!("orders-{index}"),
                "orders.example.test",
                1433,
                None,
            ))
        })
        .find(|candidate| candidate.telemetry_id().unwrap() < later_id)
        .expect("an earlier resource cursor");
    let raw =
        ReadOnlyFixture::capture_at(earlier, vec![], 880_011, "2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z").await;
    let both = raw.append(source, records, 880_012, "2020-01-01T12:05:00Z", "2020-01-01T12:05:05Z").await;
    let request = WarehouseFleetRequest { as_of: "2020-01-01T12:10:00Z".into(), ..Default::default() };
    let cancellation = CancellationToken::new();
    let budget = EvidenceService::fleet_budget();
    let full = culprit_portable_roster::builtin_roster();
    let narrow = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let owner_error =
        serde_json::to_vec(&narrow.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap_err()).unwrap();

    let intact = service(&both, full).fleet(&request, budget, &cancellation).await.unwrap();
    assert_eq!(intact.rows.len(), 2);
    for fixture in [&raw, &both] {
        let refusal = service(
            fixture,
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap(),
        )
        .fleet(&request, budget, &cancellation)
        .await
        .unwrap_err();
        assert_eq!(serde_json::to_vec(&refusal).unwrap(), owner_error);
    }
    let batch = both.manifest.batches.iter().find(|batch| batch.stream == TelemetryStream::DerivedIncidents).unwrap();
    let proof_path =
        format!("validation/{}/{}/{}/", both.contract.id().unwrap(), both.manifest.range_id, batch.batch_id);
    {
        let mut blobs = both.objects.objects.lock().unwrap();
        let (_, proof) = blobs.iter_mut().find(|(path, _)| path.starts_with(&proof_path)).unwrap();
        proof[0] ^= 1;
    }
    let full =
        service(&both, culprit_portable_roster::builtin_roster()).fleet(&request, budget, &cancellation).await.unwrap();
    // The damaged one stays in the list. Whether it has incidents can't be read any more, so it isn't shown as fine.
    let row_of = |report: &WarehouseFleetReport, is_damaged: bool| {
        let mut rows = report.rows.iter().filter(|row| (row.resource_id == later_id) == is_damaged).cloned();
        let (Some(row), None) = (rows.next(), rows.next()) else { panic!("one row") };
        row
    };
    let row = row_of(&full, true);
    assert_eq!(row.freshness, WarehouseFleetFreshness::Partial);
    assert!(row.needs_attention() && !row.input_read_complete);
    assert_eq!((row.active_incidents, row.uncertain_incidents), (0, 0));
    assert_eq!(row.output_coverage, row_of(&intact, true).output_coverage);
    assert_eq!(row.output_coverage.as_ref().unwrap().incidents, DerivedOutputCoverage::Evaluated);
    let other = |report| serde_json::to_value(row_of(report, false)).unwrap();
    assert_eq!(other(&full), other(&intact));
    assert!(!full.discovery_complete);
    let damaged = full.gaps.iter().filter_map(|gap| match gap {
        WarehouseFleetGap::DamagedRows { damaged } => Some(damaged),
        _ => None,
    });
    let until = both.manifest.collected_until.clone();
    let expected = DamagedRows { rows: 1, from: Some(until.clone()), until: Some(until) };
    assert_eq!(damaged.collect::<Vec<_>>(), [&expected]);
    let narrow = service(&both, narrow).fleet(&request, budget, &cancellation).await.unwrap_err();
    assert_eq!(serde_json::to_vec(&narrow).unwrap(), owner_error);
}

#[tokio::test]
async fn fleet_admits_the_typed_claims_of_an_admitted_derived_header() {
    let (source, mut records) = derived_diagnosis_evidence_cases().remove(0);
    assert_eq!(source.target.engine(), culprit_portable_roster::engine_ids::MSSQL);
    let incident = records
        .iter_mut()
        .find_map(|record| match record {
            TelemetryRecord::DerivedIncident(incident) => Some(incident),
            _ => None,
        })
        .unwrap();
    incident.engine = culprit_portable_roster::engine_ids::MYSQL;
    let narrow = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    narrow.admit_value(&source).unwrap();
    // On its own, the incident still requires the excluded engine that it names.
    let expected = narrow.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap_err();
    let error = culprit_model::Error::from(narrow.admit_value(&*incident).unwrap_err());
    assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(expected).unwrap());

    let fixture = ReadOnlyFixture::capture_for_foreign_owner_refusal_at(
        source,
        records,
        880_013,
        "2020-01-01T12:05:00Z",
        "2020-01-01T12:05:05Z",
    )
    .await;
    let request = WarehouseFleetRequest { as_of: "2020-01-01T12:10:00Z".into(), ..Default::default() };
    let cancellation = CancellationToken::new();
    let budget = EvidenceService::fleet_budget();
    // Bound to another engine's original, the same record is malformed regardless of membership.
    for roster in [narrow, culprit_portable_roster::builtin_roster()] {
        let error = service(&fixture, roster).fleet(&request, budget, &cancellation).await.unwrap_err();
        assert_eq!(error.detail, culprit_protocol::CollectionStop::InvalidPage.error().detail);
        assert_eq!(
            error.diagnostic().and_then(|d| d.locator_in_test()),
            Some("telemetry.export.owner_matches_capture")
        );
    }
}

#[tokio::test]
async fn fleet_charges_candidates_and_resizes_the_page_before_fetching_derived_rows() {
    let (source, records) = derived_diagnosis_evidence_cases().remove(0);
    let selected = records.len() as u32;
    let fixture =
        ReadOnlyFixture::capture_at(source, records, 880_014, "2020-01-01T12:05:00Z", "2020-01-01T12:05:05Z").await;
    let service = service(&fixture, culprit_portable_roster::builtin_roster());
    let request = WarehouseFleetRequest { as_of: "2020-01-01T12:10:00Z".into(), ..Default::default() };
    let cancellation = CancellationToken::new();
    let budget = EvidenceReadBudget { max_rows: selected, ..EvidenceService::fleet_budget() };
    let error = service.fleet(&request, budget, &cancellation).await.unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Capacity)));
    assert_eq!(fixture.store.fleet_queries(), 1);
    assert_eq!(fixture.store.row_queries(), 0, "a candidate already used one of the selected rows");

    let fits = EvidenceReadBudget { max_rows: selected + 1, max_bytes: u64::from(budget.page_bytes), ..budget };
    let report = service.fleet(&request, fits, &cancellation).await.unwrap();
    assert_eq!(report.candidate_rows, 1);
    assert_eq!(report.archive_work.selected_rows, selected);
    assert!(fixture.store.row_queries() > 0);
}

#[tokio::test]
async fn fleet_authenticates_derived_diagnoses_and_detects_staleness() {
    let (source, records) = derived_diagnosis_evidence_cases().remove(0);
    let fixture =
        ReadOnlyFixture::capture_at(source, records, 880_001, "2020-01-01T12:05:00Z", "2020-01-01T12:05:05Z").await;
    let service = service(&fixture, culprit_portable_roster::builtin_roster());
    let cancellation = CancellationToken::new();

    let fresh = service
        .fleet(
            &WarehouseFleetRequest {
                as_of: "2020-01-01T12:10:00Z".into(),
                max_age_seconds: 3600,
                ..Default::default()
            },
            EvidenceService::fleet_budget(),
            &cancellation,
        )
        .await
        .unwrap();
    assert!(fresh.discovery_complete);
    assert_eq!(fresh.rows.len(), 1);
    let row = &fresh.rows[0];
    assert_eq!(row.recent_changes, 1, "the archived deployment mark remains visible");
    assert_eq!(row.recent_regressions, 0, "a deployment mark carries no measured direction");
    assert_eq!(fresh.summary.regression_resources, 0);
    assert_eq!(fresh.summary.evaluated_resources, 1);

    let mut reply = fresh;
    let owner = &reply.rows[0].engine.clone();
    let excluded = if *owner == culprit_portable_roster::engine_ids::SQLITE {
        culprit_portable_roster::engine_ids::POSTGRES
    } else {
        culprit_portable_roster::engine_ids::SQLITE
    };
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(owner)).unwrap();
    reply.request.filter.engine = Some(excluded.clone());
    assert_eq!(roster.admit_value(&reply), Ok(()));
    reply.rows[0] = WarehouseFleetRowFacts { engine: excluded.clone(), ..(*reply.rows[0]).clone() }.into_row();
    assert_eq!(
        roster.admit_value(&reply),
        Err(culprit_model::ValueAdmissionError::Refused(roster.resolve(&excluded).unwrap_err()))
    );

    let stale = service
        .fleet(
            &WarehouseFleetRequest {
                as_of: "2020-01-02T12:10:00Z".into(),
                max_age_seconds: 1800,
                ..Default::default()
            },
            EvidenceService::fleet_budget(),
            &cancellation,
        )
        .await
        .unwrap();
    assert_eq!(stale.rows[0].freshness, WarehouseFleetFreshness::Stale);
    assert!(stale.rows[0].needs_attention());

    let roster = Arc::new(culprit_portable_roster::builtin_subset(std::slice::from_ref(&excluded)).unwrap());
    let expected = roster.require(owner).unwrap_err();
    let selection = WarehouseFleetRequest {
        filter: WarehouseFleetFilter { engine: Some(excluded.clone()), ..Default::default() },
        as_of: "2020-01-01T12:10:00Z".into(),
        ..Default::default()
    };
    let filtered = service.fleet(&selection, EvidenceService::fleet_budget(), &cancellation).await.unwrap();
    assert!(filtered.rows.is_empty());
    assert_eq!(filtered.summary.evaluated_resources, 1, "the display filter runs after the summary");
    let mut restricted = service;
    restricted.set_test_roster(roster);
    let error = restricted.fleet(&selection, EvidenceService::fleet_budget(), &cancellation).await.unwrap_err();
    assert_eq!(serde_json::to_vec(&error).unwrap(), serde_json::to_vec(&expected).unwrap());
}

async fn row_without_saved_incidents_or_findings(
    findings: DerivedOutputCoverage,
    left_out: Option<DerivedLeftOut>,
) -> WarehouseFleetRow {
    let (mut source, mut diagnosis) = derived_diagnosis_output(false, false);
    diagnosis.incidents.clear();
    diagnosis.findings.clear();
    diagnosis.description.counts = diagnosis.counts().unwrap();
    diagnosis.description.output_coverage.findings = findings;
    diagnosis.description.left_out = left_out;
    diagnosis.validate().unwrap();
    source.observation = SourceObservation::DerivedDiagnosis(Box::new(diagnosis.description.clone()));
    let fixture = ReadOnlyFixture::capture_at(
        source,
        diagnosis.into_records().collect(),
        880_015,
        "2020-01-01T12:05:00Z",
        "2020-01-01T12:05:05Z",
    )
    .await;
    let report = service(&fixture, culprit_portable_roster::builtin_roster())
        .fleet(
            &WarehouseFleetRequest { as_of: "2020-01-01T12:10:00Z".into(), ..Default::default() },
            EvidenceService::fleet_budget(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    let [row]: [WarehouseFleetRow; 1] = report.rows.try_into().unwrap();
    row
}

#[tokio::test]
async fn fleet_distinguishes_evaluated_zero_from_evidence_only_on_the_same_diagnosis() {
    let findings = DerivedOutputCoverage::EvidenceOnly { used_for: EvidenceUse::Incidents };
    let row = row_without_saved_incidents_or_findings(findings.clone(), None).await;
    assert!(row.input_read_complete);
    assert_eq!(row.freshness, WarehouseFleetFreshness::Partial);
    assert_eq!((row.active_incidents, row.high_findings), (0, 0));
    let coverage = row.output_coverage.as_ref().unwrap();
    assert_eq!(coverage.incidents, DerivedOutputCoverage::Evaluated);
    assert_eq!(coverage.findings, findings);
    assert_eq!(coverage.changes, DerivedOutputCoverage::Evaluated);
    assert_eq!(row.recent_changes, 1);
}

#[tokio::test]
async fn fleet_reports_unsaved_outputs_independently_of_input_coverage() {
    for omitted in [
        DerivedLeftOut::new(1, 0, []),
        DerivedLeftOut::new(0, 0, ["check-a", "check-a"]),
        DerivedLeftOut::new(0, 1, []),
    ] {
        let omitted = omitted.unwrap();
        let row =
            row_without_saved_incidents_or_findings(DerivedOutputCoverage::Evaluated, Some(omitted.clone())).await;
        assert_eq!(row.freshness, WarehouseFleetFreshness::Partial);
        assert!(row.needs_attention() && row.input_read_complete);
        assert_eq!(row.left_out.as_ref(), Some(&omitted));
        let coverage = row.output_coverage.as_ref().unwrap();
        assert_eq!(coverage.incidents, DerivedOutputCoverage::Evaluated);
        assert_eq!(coverage.findings, DerivedOutputCoverage::Evaluated);
        assert_eq!((row.active_incidents, row.high_findings, row.recent_changes), (0, 0, 1));
    }
}

#[tokio::test]
async fn fleet_reports_raw_only_when_database_lacks_derived_diagnosis() {
    let raw = waits("boundary:warehouse", &"a".repeat(64), 880_002, true, true);
    let fixture = ReadOnlyFixture::capture_at(
        raw.manifest.source,
        vec![],
        880_002,
        "2020-01-01T12:00:00Z",
        "2020-01-01T12:00:01Z",
    )
    .await;
    let service = service(&fixture, culprit_portable_roster::builtin_roster());
    let report = service
        .fleet(
            &WarehouseFleetRequest {
                as_of: "2020-01-01T12:05:00Z".into(),
                max_age_seconds: 1800,
                ..Default::default()
            },
            EvidenceService::fleet_budget(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(report.rows.len(), 1);
    assert_eq!(report.rows[0].freshness, WarehouseFleetFreshness::NoDerivedDiagnosis);
    assert!(report.rows[0].output_coverage.is_none());
    assert_eq!(serde_json::to_value(&report.rows[0]).unwrap().get("output_coverage"), Some(&Value::Null));
}
