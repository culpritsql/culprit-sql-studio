//! A declaration describes the owner's interpretation. Observations belong to each scan.

use crate::fixture_admission::fixture_engine;
use culprit_model::{
    Capability, CheckEngines, CheckSupport, Roster, check_evidence::CheckStatus, finding::CheckInfo, i18n,
    workload::RequestEvidence,
};
use culprit_portable_roster::engine_ids::SQLITE;

fn declarations(roster: &Roster) -> Vec<CheckInfo> {
    let engines = CheckEngines::Admitted(roster);
    culprit_core::analysis::all().into_iter().map(|check| check.info_in(engines)).collect()
}

fn collector(support: CheckSupport) -> Roster {
    super::roster_with_support(fixture_engine(SQLITE).spec(), support)
}

#[test]
fn independent_collectors_only_advertise_the_analyses_they_can_interpret() {
    let advertised = |support| {
        let roster = collector(support);
        declarations(&roster)
            .into_iter()
            .filter(|info| {
                !info.engines.is_empty()
                    && matches!(
                        info.id.as_str(),
                        "duplicate-index"
                            | "unindexed-fk"
                            | "plan-insights"
                            | "repeated-request"
                            | "log-volume"
                            | "planning-time"
                            | "large-rows"
                            | "big-result"
                            | "regression"
                            | "plan-warnings"
                    )
            })
            .map(|info| (info.id.as_str().to_owned(), info.requires))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        advertised(CheckSupport { plan_insights: true, ..Default::default() }),
        [("plan-insights".to_owned(), vec![Capability::QueryPlans])]
    );
    assert_eq!(
        advertised(CheckSupport { repeated_request: true, ..Default::default() }),
        [("repeated-request".to_owned(), vec![Capability::QueryLog])]
    );
    assert_eq!(
        advertised(CheckSupport { duplicate_index: true, unindexed_foreign_key: true, ..Default::default() }),
        [
            ("duplicate-index".to_owned(), vec![Capability::TableStats]),
            ("unindexed-fk".to_owned(), vec![Capability::TableStats]),
        ]
    );
    assert_eq!(
        advertised(CheckSupport { planning_time: true, ..Default::default() }),
        [("planning-time".to_owned(), vec![])]
    );
}

#[test]
fn request_support_keeps_absent_empty_and_repeated_observations_distinct() {
    let roster = collector(CheckSupport { repeated_request: true, ..Default::default() });
    let owner = roster.require(&SQLITE).unwrap();
    let assess = |language, requests| {
        let mut snapshot: culprit_core::SnapshotDraft =
            serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
        let workload = snapshot.workload.as_mut().unwrap();
        for query in &mut workload.queries {
            query.requests = None;
        }
        let query = &mut workload.queries[0];
        let id = format!("repeated-request:{}", query.id);
        query.requests = requests;
        let report =
            i18n::scope(language, || culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap());
        let status =
            report.assessments.iter().find(|assessment| assessment.check == "repeated-request").unwrap().status;
        (status, report.findings.iter().any(|finding| finding.id.as_str() == id))
    };
    for language in ["en", "fr"] {
        assert_eq!(assess(language, None), (CheckStatus::InsufficientEvidence, false));
        let counts = |requests, repeated_requests, most_calls| {
            Some(RequestEvidence { requests, repeated_requests, most_calls, sample_truncated: false })
        };
        assert_eq!(assess(language, counts(0, 0, 0)), (CheckStatus::Assessed, false));
        assert_eq!(assess(language, counts(4, 3, 10)), (CheckStatus::Findings, true));
    }
}
