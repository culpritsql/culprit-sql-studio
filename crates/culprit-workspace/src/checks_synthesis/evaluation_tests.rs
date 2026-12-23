//! The saved check inventory is a replay input even in a reader-only build.
use culprit_model::{
    CheckAssessment, CheckStatus, NativeIdentity,
    derived_diagnosis::{CollectedAnalysisLimit, CollectedQueryPopulation},
    finding::LockedCheck,
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::derived_diagnosis::{DerivedFindingScope, MAX_DERIVED_EVALUATION_BYTES};
use culprit_protocol::{AssessedChecks, EvaluationSink};
use culprit_synthesis::evaluation::Evaluations;

fn query_population<'a>(
    population: CollectedQueryPopulation,
    assessments: &'a [CheckAssessment],
    locked: &'a [LockedCheck],
) -> AssessedChecks<'a> {
    AssessedChecks {
        owner: crate::fixture_admission::fixture_engine(engine_ids::MSSQL),
        input: 0,
        scope: DerivedFindingScope::QueryHistory { population },
        assessments,
        locked,
        catalog_inputs: &[],
        limitations: vec![],
    }
}

#[test]
fn real_saved_check_shapes_share_state_and_bound_large_multi_population_details_without_healthy_absence() {
    let report: serde_json::Value =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
    let assessments: Vec<CheckAssessment> = serde_json::from_value(report["assessments"].clone()).unwrap();
    let locked: Vec<LockedCheck> = serde_json::from_value(report["locked"].clone()).unwrap();
    let mut evaluations = Evaluations::default();
    for index in 0..100u32 {
        let population = CollectedQueryPopulation::Population { identity: NativeIdentity::new(index.to_string()) };
        let mut input = query_population(population, &assessments, &locked);
        input.limitations.push(CollectedAnalysisLimit::MissingSchema);
        evaluations.record(input).unwrap();
    }
    let compact = evaluations.finish();
    assert_eq!(compact.assessment_count, 100);
    assert!(!compact.assessments.is_empty());
    assert!(
        compact.assessments.iter().all(|population| population.limitations == [CollectedAnalysisLimit::MissingSchema])
    );
    let expected_ids = assessments
        .iter()
        .map(|assessment| assessment.check.as_str())
        .chain(locked.iter().map(|lock| lock.check.id.as_str()))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(compact.checks.len(), expected_ids.len());
    for lock in &locked {
        let state = compact.checks.iter().find(|state| state.check == lock.check.id.as_str()).unwrap();
        assert_eq!(state.status, CheckStatus::Unavailable);
        assert_eq!(state.missing, lock.missing);
        let original = assessments.iter().find(|assessment| assessment.check == lock.check.id.as_str()).unwrap();
        assert_eq!(
            state.reason,
            original.reason.as_ref().map(|reason| culprit_model::sql::redact_prose_for_grammar(
                reason,
                crate::fixture_admission::fixture_engine(engine_ids::MSSQL).grammar(),
                culprit_model::sql::ProseSource::Engine,
            ))
        );
    }
    assert_eq!(compact.assessments.len() as u32 + compact.omitted_assessments, 100);
    assert!(compact.omitted_assessments > 0, "the manifest budget preserves explicit omitted coverage");
    assert!(serde_json::to_vec(&compact).unwrap().len() <= MAX_DERIVED_EVALUATION_BYTES);
}

#[test]
fn assessment_and_lock_are_one_unavailable_check_while_repeated_or_contradictory_facets_refuse() {
    let report: serde_json::Value =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.report.json")).unwrap();
    let mut assessment: CheckAssessment = serde_json::from_value(
        report["assessments"]
            .as_array()
            .unwrap()
            .iter()
            .find(|assessment| assessment["check"] == "repeated-request")
            .unwrap()
            .clone(),
    )
    .unwrap();
    let lock: LockedCheck = serde_json::from_value(report["locked"][0].clone()).unwrap();
    assert_eq!(assessment.check, lock.check.id.as_str());
    assessment.reason = Some(culprit_model::LocalizedText::engine("private-assessment-reason-4891"));
    let mut assessments = vec![assessment.clone()];
    let mut locks = vec![lock.clone()];
    let mut inventory = Evaluations::default();
    inventory.record(query_population(CollectedQueryPopulation::Unknown, &assessments, &locks)).unwrap();
    let compact = inventory.finish();
    assert_eq!(compact.checks.len(), 1);
    assert_eq!(compact.assessments[0].checks.len(), 1);
    assert_eq!(compact.checks[0].reason.as_deref(), Some("…"));
    assert!(!serde_json::to_string(&compact).unwrap().contains(assessment.reason.as_deref().unwrap()));
    assert_eq!(compact.checks[0].missing, lock.missing);
    assert_eq!(compact.checks[0].status, CheckStatus::Unavailable);
    let mut refused = Evaluations::default();
    assessments[0].status = CheckStatus::Assessed;
    assert!(refused.record(query_population(CollectedQueryPopulation::Unknown, &assessments, &locks)).is_err());
    assessments[0] = assessment.clone();
    assessments.push(assessment);
    assert!(refused.record(query_population(CollectedQueryPopulation::Unknown, &assessments, &locks)).is_err());
    assessments.pop();
    locks.push(lock);
    assert!(refused.record(query_population(CollectedQueryPopulation::Unknown, &assessments, &locks)).is_err());
    assert_eq!(refused.finish(), Default::default());
}
