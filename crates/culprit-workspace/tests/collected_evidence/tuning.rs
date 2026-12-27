use super::*;
use culprit_model::{error_detail::DeliveryProblem, identity::SharedResourceKind, time::ObservationBounds};
use culprit_protocol::{CollectionTarget, SourcePartition, TelemetryStream};

use crate::capture_fixtures::tuning::TuningCase;
use culprit_core::{
    collected_resource_analysis::CollectedResourceAnalysis, evidence::EvidenceCapture, facts::EngineFact,
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::RecoveryPayloadBudget;
use culprit_model::coverage::SourceOutcome;
use culprit_model::{coverage::SourceState, error::ErrorDetail};
use culprit_mssql::workload_advice::tuning::report;
use culprit_mssql_portable::reports::tuning::TuningReport;
use culprit_workspace::collected_resources;

use crate::capture_fixtures::own_reports;

fn replayed(capture: &EvidenceCapture) -> CollectedResourceAnalysis<TuningReport> {
    let CollectedResourceAnalysis { context, report } = own_reports::tuning::replayed(capture);
    CollectedResourceAnalysis { context, report: own_reports::tuning::only(&report).clone() }
}

/// What SQL Server makes of these rows without a capture around them.
fn explained(rows: &[&TuningObservation], sources: &[SourceOutcome]) -> culprit_model::Result<TuningReport> {
    let evidence = rows.iter().map(|row| match row.own_fact() {
        EngineFact::Mssql(fact) => Some((row.source.as_str(), fact.tuning_evidence()?)),
        _ => None,
    });
    report::explain(evidence, sources)
}

#[tokio::test]
async fn authenticated_tuning_points_reuse_the_pure_view_without_inventing_query_or_management_authority() {
    for (_, source, records) in crate::capture_fixtures::tuning::tuning_evidence_cases() {
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let capture = fixture.read_families(&[EvidenceFamily::TuningObservations]).await;
        let analysis = replayed(&capture);
        assert_eq!(analysis.context.records.len(), records.len());
        let rows = capture
            .records()
            .iter()
            .map(|record| match &record.row().record {
                TelemetryRecord::Tuning(observation) => observation,
                _ => panic!("tuning record"),
            })
            .collect::<Vec<_>>();
        let pure = explained(&rows, &analysis.report.sources).unwrap();
        assert_eq!(serde_json::to_value(&pure).unwrap(), serde_json::to_value(&analysis.report).unwrap());
        assert_eq!(analysis.report.entries.len(), records.len());
        assert!(analysis.context.read_gaps.is_empty());
        let derived = serde_json::to_string(&analysis.report).unwrap();
        assert!(!derived.contains("EXEC ") && !derived.contains("OPTION(MAXDOP"));
        for entry in &analysis.report.entries {
            assert!(rows.iter().any(|row| row.source == entry.source && row.fact.key() == entry.observation_key));
        }
    }
}

#[tokio::test]
async fn forced_plans_and_recommendations_cannot_trade_declared_views_with_identical_counts() {
    let (source, mut records) = crate::capture_fixtures::tuning::tuning_scope_evidence();
    let fixture = Fixture::new(source.clone(), records.clone()).await;
    let capture = fixture.read_families(&[EvidenceFamily::TuningObservations]).await;
    let baseline = replayed(&capture);
    let [TelemetryRecord::Tuning(forced), TelemetryRecord::Tuning(recommendation), ..] = records.as_mut_slice() else {
        panic!("both native tuning views")
    };
    assert_eq!(forced.source, culprit_mssql::read_sources::query_store::FORCED_PLANS.id);
    assert_eq!(recommendation.source, culprit_mssql::read_sources::query_store::TUNING_RECOMMENDATIONS.id);
    std::mem::swap(&mut forced.source, &mut recommendation.source);
    let admitted = records[..2]
        .iter()
        .filter(|record| ExportedRecord::new(&source, capture.capture(), (*record).clone()).is_ok())
        .count();
    let rows = records
        .iter()
        .map(|record| {
            let TelemetryRecord::Tuning(row) = record else { unreachable!() };
            row
        })
        .collect::<Vec<_>>();
    let explained = explained(&rows, &baseline.report.sources).is_ok();
    assert_eq!((admitted, explained), (0, false));
}

#[tokio::test]
async fn missing_warehouse_rows_do_not_erase_native_failure_or_scope_context() {
    let (source, records) = crate::capture_fixtures::tuning::tuning_evidence(TuningCase::Complete);
    let fixture = Fixture::new(source, records).await;
    fixture.remove_first_row(TelemetryStream::TuningObservations);
    let capture = fixture.read_families(&[EvidenceFamily::TuningObservations]).await;
    let analysis = replayed(&capture);
    assert_eq!(analysis.report.entries.len(), 3);
    assert!(!analysis.context.read_gaps.is_empty());
    assert!(analysis.report.sources.iter().all(|source| source.state == SourceState::Partial));
    assert!(analysis.report.entries.iter().any(|entry| entry.scope
        == Some(culprit_mssql_portable::reports::tuning::QueryStoreScope::ReplicaGroup { id: "7".into() })));
}

#[tokio::test]
async fn large_tuning_bodies_require_explicit_bounded_recovery_and_never_become_commands() {
    let (source, records) = crate::capture_fixtures::tuning::tuning_evidence(TuningCase::LargeDefinition);
    let fixture = Fixture::new(source.clone(), records.clone()).await;
    let before = fixture.recovery_object_reads();
    let preview = fixture.read_families(&[EvidenceFamily::TuningObservations]).await;
    assert!(!preview.is_read_complete());
    assert_eq!(fixture.recovery_object_reads(), before);
    let partial = replayed(&preview);
    assert_eq!(partial.report.entries.len(), records.len() - 1);
    let full = fixture
        .read_families_with_recovery(&[EvidenceFamily::TuningObservations], RecoveryPayloadBudget::default())
        .await;
    crate::capture_fixtures::tuning::assert_tuning_capture(&full, &source, &records);
    let complete = replayed(&full);
    assert_eq!(complete.report.entries.len(), records.len());
    assert_eq!(full.metrics().recovery_objects, 1);
    assert_eq!(fixture.recovery_object_reads(), before + 1);
    assert!(!serde_json::to_string(&complete.report).unwrap().contains("column_399"));
}

#[tokio::test]
async fn wrong_dataset_family_or_shared_subject_cannot_be_reinterpreted_as_tuning() {
    let (source, records) = crate::capture_fixtures::tuning::tuning_evidence(TuningCase::Complete);
    let fixture = Fixture::new(source, records).await;
    let right = fixture.read_families(&[EvidenceFamily::TuningObservations]).await;
    assert!(!replayed(&right).report.entries.is_empty());
    let wrong = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    assert_eq!(
        own_reports::tuning::explain(&wrong).unwrap_err().detail,
        Some(ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema))
    );
    let (source, records) = crate::capture_fixtures::object_definitions::object_definition_evidence_cases().remove(0);
    let fixture = Fixture::new(source, records).await;
    let wrong = fixture.read_families(&[EvidenceFamily::ObjectDefinitions]).await;
    assert_eq!(
        own_reports::tuning::explain(&wrong).unwrap_err().detail,
        Some(ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema))
    );
    let (mut source, records) = crate::capture_fixtures::tuning::tuning_evidence(TuningCase::Complete);
    let (shared, _) = crate::common::collector::shared_resource(SharedResourceKind::Instance, "native-instance");
    source.target = shared.target;
    let wrong = Fixture::read_for_foreign_owner_refusal(source, records, EvidenceFamily::TuningObservations).await;
    assert_eq!(
        own_reports::tuning::explain(&wrong).unwrap_err().detail,
        Some(ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema))
    );
}

#[tokio::test]
async fn original_local_forcing_and_scalar_work_replay_as_independent_context_after_recovery() {
    use crate::capture_fixtures::object_definitions::parameters::ParameterEvidenceCase;
    use crate::capture_fixtures::object_definitions::parameters::parameter_evidence;
    let (source, records) = crate::capture_fixtures::tuning::tuning_evidence(TuningCase::LocalForcedRecovery);
    assert_eq!(source.target.database().unwrap().incarnation, None);
    let fixture = Fixture::new(source.clone(), records.clone()).await;
    let capture = fixture
        .read_families_with_recovery(&[EvidenceFamily::TuningObservations], RecoveryPayloadBudget::default())
        .await;
    crate::capture_fixtures::tuning::assert_tuning_capture(&capture, &source, &records);
    let tuning = replayed(&capture);
    let says = |limit| tuning.report.limitations.iter().any(|text| text.source() == Some(&limit));
    assert!(says(culprit_model::message!("view.tuning.limit.execution")));
    assert!(says(culprit_model::message!("view.tuning.limit.management")));
    let original_forcing = records
        .iter()
        .find_map(|record| match record {
            TelemetryRecord::Tuning(TuningObservation {
                fact:
                    TuningFact::Engine(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::MssqlTuningForcedPlan(value),
                    )),
                ..
            }) => Some(value),
            _ => None,
        })
        .unwrap();
    assert_eq!(original_forcing.plan_scope, culprit_mssql_portable::reports::tuning::QueryStoreScope::Local);
    assert_eq!(original_forcing.forcing.as_deref(), Some("MANUAL"));
    assert_eq!(original_forcing.reset, culprit_model::time::ResetMarker::Unknown);
    let (plan_source, plan_records) = parameter_evidence(ParameterEvidenceCase::AccessMismatch);
    assert_eq!(plan_source.target, source.target);
    assert_eq!(plan_source.partition, source.partition);
    let prior = source.observation.snapshot().unwrap();
    let later = plan_source.observation.snapshot().unwrap();
    assert!(ObservationBounds::new(&prior.observed_until, &later.observed_from).is_some());
    assert_ne!(
        prior.observed_from, later.observed_from,
        "matching owner does not invent the same clock or application"
    );
    let plans = Fixture::new(plan_source, plan_records).await;
    let plan_capture =
        plans.read_families_with_recovery(&[EvidenceFamily::ObjectDefinitions], RecoveryPayloadBudget::default()).await;
    let plan = collected_resources::cached_plans_in(&plan_capture, crate::fixture_admission::fixture_roster()).unwrap();
    #[cfg(feature = "mssql")]
    {
        let plan = plan.report.entries[0].plan.as_ref().unwrap();
        let parameter = plan
            .insights
            .as_ref()
            .unwrap()
            .items
            .iter()
            .find(|insight| insight.rule.as_str() == "parameter-context")
            .unwrap();
        assert_eq!(parameter.severity, culprit_model::Severity::Low);
        assert_eq!(parameter.impact, 0.0);
        assert!(parameter.fix_sql.is_none());
        assert_eq!(parameter.fix, culprit_model::t!("insight.parameter_context.fix"));
    }
    let expected_tuning = serde_json::to_value(&tuning).unwrap();
    let expected_plan = serde_json::to_value(&plan).unwrap();
    fixture.unpublish();
    plans.unpublish();
    assert_eq!(serde_json::to_value(replayed(&capture)).unwrap(), expected_tuning);
    assert_eq!(
        serde_json::to_value(
            collected_resources::cached_plans_in(&plan_capture, crate::fixture_admission::fixture_roster()).unwrap()
        )
        .unwrap(),
        expected_plan
    );
    let rendered = serde_json::to_string(&tuning.report).unwrap() + &serde_json::to_string(&plan.report).unwrap();
    for private in [
        "private-original-compiled-canary",
        "private-original-runtime-canary",
        "private-statement-canary",
        "<ShowPlanXML",
        "EXEC ",
        "column_399",
    ] {
        assert!(!rendered.contains(private), "{private}");
    }
}

#[tokio::test]
async fn local_tuning_requires_its_vendor_and_complete_original_instance_owner() {
    let (source, records) = crate::capture_fixtures::tuning::tuning_evidence(TuningCase::LocalForcedPlan);
    let fixture = Fixture::new(source, records).await;
    let right = fixture.read_families(&[EvidenceFamily::TuningObservations]).await;
    assert!(!replayed(&right).report.entries.is_empty());
    for wrong in ["foreign-engine", "node", "unknown-epoch"] {
        let (mut source, records) = crate::capture_fixtures::tuning::tuning_evidence(TuningCase::LocalForcedPlan);
        if wrong == "foreign-engine" {
            let CollectionTarget::Database(database) = &mut source.target else { unreachable!() };
            database.engine = culprit_portable_roster::engine_ids::POSTGRES;
        }
        let SourcePartition::InstanceLocal { member, epoch } = &mut source.partition else { unreachable!() };
        match wrong {
            "foreign-engine" => member.as_mut().unwrap().engine = culprit_portable_roster::engine_ids::POSTGRES,
            "node" => member.as_mut().unwrap().kind = SharedResourceKind::Node,
            "unknown-epoch" => *epoch = None,
            _ => unreachable!(),
        }
        if wrong == "unknown-epoch" {
            let SourceObservation::Snapshot { snapshot, header: None, scope: None } = &mut source.observation else {
                unreachable!()
            };
            for coverage in &mut snapshot.sources {
                coverage.complete_scope = false;
                coverage.state = culprit_model::coverage::SourceState::Partial;
            }
        }
        assert!(source.partition_is_consistent(), "{wrong} must reach the SDK as a coherent original source");
        let family = EvidenceFamily::TuningObservations;
        let capture = if wrong == "foreign-engine" {
            Fixture::read_for_foreign_owner_refusal(source, records, family).await
        } else {
            Fixture::new(source, records).await.read_families(&[family]).await
        };
        // Another engine's capture is no broken one. It is only not what this report is about.
        let problem =
            if wrong == "foreign-engine" { DeliveryProblem::UnsupportedSchema } else { DeliveryProblem::Integrity };
        assert_eq!(
            own_reports::tuning::explain(&capture).unwrap_err().detail,
            Some(ErrorDetail::Delivery(problem)),
            "{wrong}",
        );
    }
}
