//! Register the portable log-request rule on the admitted scan.

use crate::Finding;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Scan;
use culprit_check_kit::evidence::requirements::Observation;
use culprit_checks::repeated_request::RepeatedRequestDiagnosis;
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{Capability, CheckId, t};

const ID: &str = "repeated-request";

pub(crate) fn bind() -> RepeatedRequestDiagnosis {
    RepeatedRequestDiagnosis::new(CheckId::parse(ID).expect("declared check ID"))
}

pub fn repeated_request_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.repeated_request.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|support| support.btree_duplicate_or_fk),
        requires: vec![Capability::QueryLog],
        description: t!("check.repeated_request.info.description"),
    }
}

check!(
    RepeatedRequestCheck: repeated_request_info,
    kit = run,
    evidence = &[Evidence::Observed(Observation::RequestCounts, &[])],
);

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    Ok(culprit_checks::analyze(scan, source.roster(), &[&bind()])?.into_iter().map(Finding::from).collect())
}

#[cfg(test)]
mod tests {
    #[test]
    fn registered_request_counts_preserve_zero_and_replay() {
        use crate::retained_synthesis::report_parts::{ReportInput, ReportPartsBuilder};
        use crate::synthesis_report::RetainedReportParts;
        use culprit_model::workload::RequestEvidence;

        let fixture = include_str!("../../../../../../fixtures/sqlite-demo.json");
        let mut snapshot: crate::SnapshotDraft = serde_json::from_str(fixture).unwrap();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        let slots = culprit_check_kit::Contributions::default();
        let pipeline = crate::analysis::Pipeline::builtin();
        let live = |snapshot| pipeline.run_with_contributions(snapshot, &roster, owner, &slots).unwrap();
        let replay = |snapshot| {
            culprit_protocol::assemble_report::<RetainedReportParts, _>(
                ReportInput { snapshot, roster: &roster, owner, contributions: &slots },
                |input| pipeline.build(input),
            )
            .unwrap()
        };
        let findings = |report: &crate::Report| {
            report
                .findings
                .iter()
                .filter(|finding| finding.check == "repeated-request")
                .map(|finding| serde_json::to_value(finding).unwrap())
                .collect::<Vec<_>>()
        };
        let assessment = |report: &crate::Report| {
            report.assessments.iter().find(|assessment| assessment.check == "repeated-request").unwrap().status
        };

        let updates = |snapshot: &mut crate::SnapshotDraft, requests| {
            let workload = snapshot.workload.as_mut().unwrap();
            for query in &mut workload.queries {
                query.requests = None;
            }
            workload.queries[0].requests = requests;
        };
        updates(
            &mut snapshot,
            Some(RequestEvidence { requests: 4, repeated_requests: 3, most_calls: 10, sample_truncated: true }),
        );
        let observed = findings(&live(snapshot.clone()));
        assert_eq!(observed.len(), 1);
        assert_eq!(observed, findings(&replay(snapshot.clone())));
        updates(
            &mut snapshot,
            Some(RequestEvidence { requests: 0, repeated_requests: 0, most_calls: 0, sample_truncated: false }),
        );
        let zero = live(snapshot.clone());
        assert!(findings(&zero).is_empty());
        assert_eq!(assessment(&zero), culprit_model::check_evidence::CheckStatus::Assessed);
        updates(&mut snapshot, None);
        let absent = replay(snapshot);
        assert!(findings(&absent).is_empty());
        assert_eq!(assessment(&absent), culprit_model::check_evidence::CheckStatus::InsufficientEvidence);
    }
}
