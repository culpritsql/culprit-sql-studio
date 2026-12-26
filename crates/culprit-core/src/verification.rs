//! Bind the admitted scans and engine-specific evidence to portable report verification.
use crate::finding::Report;
use culprit_checks::views::verification::{History, ReportPair, Scan};
use culprit_model::reports::verification::Verification;

fn scan(report: &Report) -> Scan<'_, crate::FindingFacts> {
    Scan {
        id: &report.snapshot.id,
        taken_at: &report.snapshot.taken_at,
        connection: &report.snapshot.connection,
        findings: report.findings.iter().map(|finding| &finding.base).collect(),
        history: report.snapshot.workload.as_ref().map(History::from),
        no_workload: report.summary.no_workload.as_deref(),
        coverage: report.coverage(),
    }
}

/// Check the requested findings, or every actionable finding in the earlier report when the selection is empty.
pub fn compare_reports(before: &Report, after: &Report, ids: &[String]) -> Verification {
    let pair = ReportPair {
        before: scan(before),
        after: scan(after),
        identity: before.snapshot.database_comparison(&after.snapshot),
        measurement: before.snapshot.report_comparison(&after.snapshot),
    };
    pair.verify(ids, |was| {
        after.finding_absence_problem_with_baseline(
            &was.id,
            &was.check,
            &was.queries.iter().map(|query| query.id.as_str()).collect::<Vec<_>>(),
            was.facts.plan_baseline.as_ref(),
        )
    })
}

#[cfg(test)]
mod counter_verification_tests {
    use super::{Report, ReportPair, Scan, compare_reports, scan};
    use culprit_model::Capability;
    use culprit_model::i18n::ReportText;
    use culprit_model::reports::verification::{VerifiedFinding, VerifyStatus, summary};
    use culprit_model::time::Comparison;

    // Exercise the same view as a scan after identity and measurement comparison have passed.
    fn still_present_note(was: &crate::Finding, now: &crate::Finding, report: &Report) -> Option<String> {
        let pair = ReportPair {
            before: Scan { findings: vec![&was.base], ..scan(report) },
            after: Scan { findings: vec![&now.base], ..scan(report) },
            identity: Comparison::Compatible,
            measurement: Comparison::Compatible,
        };
        let result = pair.verify(&[was.id.to_string()], |_| panic!("present finding"));
        assert_eq!(result.findings[0].status, VerifyStatus::StillPresent);
        result.findings.into_iter().next().unwrap().note.map(|note| note.to_string())
    }

    #[test]
    fn unknown_and_duplicate_ids_cannot_establish_a_fix_or_a_new_finding() {
        let mut before: Report =
            serde_json::from_str(include_str!("../../../fixtures/mssql-demo.report.json")).unwrap();
        before.findings.truncate(1);
        let id = before.findings[0].id.to_string();
        let mut empty = before.clone();
        empty.findings.clear();
        let absent = compare_reports(&empty, &empty, &["absent".into()]);
        assert_eq!(absent.findings[0].status, VerifyStatus::Unknown);
        assert_eq!(
            absent.findings[0].note.as_deref(),
            Some(
                "Neither the latest scan nor the new one reports it: it may have been fixed before the latest scan. Current ids come from `culprit findings`."
            )
        );
        before.findings.push(before.findings[0].clone());
        for (first, last) in [(&before, &empty), (&empty, &before)] {
            let comparison = compare_reports(first, last, std::slice::from_ref(&id));
            let item = &comparison.findings[0];
            assert_eq!(item.status, VerifyStatus::Unknown);
            assert!(item.before.is_none() && item.after.is_none());
            assert!(compare_reports(first, last, &[]).new_findings.is_empty());
        }
    }

    /// Two engines can call the same source by different names. A person has to find it on the server that was read.
    #[test]
    fn a_report_names_the_source_that_a_check_missed_as_its_own_engine_does() {
        let needs = |saved: &str, missing| {
            let mut report: Report = serde_json::from_str(saved).unwrap();
            let lock = report.locked.first_mut().expect("a check that couldn't run");
            lock.missing = vec![missing];
            let check = lock.check.id.clone();
            report.check_absence_problem(check.as_str()).unwrap()
        };
        let sql_server = include_str!("../../../fixtures/mssql-demo.report.json");
        let postgres = include_str!("../../../fixtures/pg-demo.report.json");
        let mysql = include_str!("../../../fixtures/mysql-demo.report.json");
        assert_eq!(needs(sql_server, Capability::EstimatedPlans), "Needs Estimated plans (SHOWPLAN).");
        assert_eq!(needs(postgres, Capability::EstimatedPlans), "Needs Estimated plans (EXPLAIN).");
        assert_eq!(needs(postgres, Capability::StatementStats), "Needs pg_stat_statements.");
        assert_eq!(needs(mysql, Capability::PerformanceSchema), "Needs performance_schema statement digests.");
        assert_eq!(needs(postgres, Capability::IndexUsage), "Needs Index usage statistics.");
    }

    #[test]
    fn ambiguous_assessments_never_prove_absence_in_either_order() {
        let mut report: Report =
            serde_json::from_str(include_str!("../../../fixtures/mssql-demo.report.json")).unwrap();
        let mut assessment = report.assessments.first().unwrap().clone();
        let check = assessment.check.clone();
        assessment.status = culprit_model::check_evidence::CheckStatus::Assessed;
        assessment.reason = None;
        report.locked.clear();
        report.assessments = vec![assessment.clone()];
        assert!(report.check_absence_problem(&check).is_none());
        assessment.status = culprit_model::check_evidence::CheckStatus::Unavailable;
        report.assessments.push(assessment);
        for _ in 0..2 {
            assert!(report.check_absence_problem(&check).is_some());
            assert!(report.finding_absence_problem("id", &check, &[]).is_some());
            report.assessments.reverse();
        }
    }

    #[test]
    fn a_query_subject_without_links_still_requires_statement_history() {
        let mut before: Report =
            serde_json::from_str(include_str!("../../../fixtures/mssql-demo.report.json")).unwrap();
        let mut query = before.findings.iter().find(|f| f.id == "failing-query:263").unwrap().clone();
        query.subject.kind = culprit_model::finding::SubjectKind::Query;
        query.queries.clear();
        query.verification_basis = culprit_model::finding::VerificationBasis::Rescan;
        let id = query.id.to_string();
        before.findings = vec![query];
        let mut after = before.clone();
        after.findings.clear();
        after.snapshot.workload = None;
        after.summary.no_workload = Some("Missing query evidence.".into());
        let result = compare_reports(&before, &after, &[id]);
        assert_eq!(result.findings[0].status, VerifyStatus::Unknown);
        assert!(result.findings[0].note.as_deref().unwrap().contains("Missing query evidence"));
    }

    #[test]
    fn losing_counters_never_proves_a_fix_on_any_provider() {
        for engine in [
            culprit_portable_roster::engine_ids::MSSQL,
            culprit_portable_roster::engine_ids::POSTGRES,
            culprit_portable_roster::engine_ids::MYSQL,
            culprit_portable_roster::engine_ids::SQLITE,
        ] {
            let mut before: Report =
                serde_json::from_str(include_str!("../../../fixtures/mssql-demo.report.json")).unwrap();
            before.snapshot.server.engine = engine.clone();
            before.snapshot.identity.as_mut().unwrap().engine = engine.clone();
            before.findings.truncate(1);
            before.findings[0].verification_basis = culprit_model::finding::VerificationBasis::CounterChange;
            let mut after = before.clone();
            after.findings.clear();
            let result = compare_reports(&before, &after, &[]);
            assert_eq!(result.findings[0].status, VerifyStatus::Unknown, "{engine:?}");
            // A schema change with normal rescan evidence can still be confirmed gone.
            before.findings[0].verification_basis = culprit_model::finding::VerificationBasis::Rescan;
            let check = before.findings[0].check.as_str();
            let assessment = after.assessments.iter_mut().find(|a| a.check == check).unwrap();
            assessment.status = culprit_model::check_evidence::CheckStatus::Assessed;
            assessment.reason = None;
            assert_eq!(compare_reports(&before, &after, &[]).findings[0].status, VerifyStatus::Fixed);
        }
    }

    #[test]
    fn incomplete_or_unregistered_checks_do_not_verify_absence_even_with_other_positive_findings() {
        let mut before: Report =
            serde_json::from_str(include_str!("../../../fixtures/mssql-demo.report.json")).unwrap();
        before.findings.truncate(1);
        let finding = &mut before.findings[0];
        finding.verification_basis = culprit_model::finding::VerificationBasis::Rescan;
        let check = finding.check.clone();
        let mut after = before.clone();
        after.findings.clear();
        for status in [
            culprit_model::check_evidence::CheckStatus::Unavailable,
            culprit_model::check_evidence::CheckStatus::InsufficientEvidence,
            culprit_model::check_evidence::CheckStatus::Findings,
        ] {
            let assessment = after.assessments.iter_mut().find(|a| a.check == check).unwrap();
            assessment.status = status;
            assessment.reason =
                Some(culprit_model::LocalizedText::engine("Only part of the required source was collected."));
            // A global source failure retains no per-query coverage, as the pipeline's evidence evaluator records.
            assessment.assessed_queries.clear();
            assert_eq!(compare_reports(&before, &after, &[]).findings[0].status, VerifyStatus::Unknown);
        }
        after.assessments.retain(|a| a.check != check);
        assert_eq!(compare_reports(&before, &after, &[]).findings[0].status, VerifyStatus::Unknown);
        // Positive evidence of inapplicability (e.g. the last foreign key was dropped) can establish absence.
        after.assessments.push(culprit_model::check_evidence::CheckAssessment {
            check,
            title: String::new(),
            status: culprit_model::check_evidence::CheckStatus::NotApplicable,
            reason: Some(culprit_model::LocalizedText::engine("The complete catalog contains no such objects.")),
            reason_about: Vec::new(),
            assessed_queries: Vec::new(),
            unlisted: Vec::new(),
            limits: Vec::new(),
        });
        assert_eq!(compare_reports(&before, &after, &[]).findings[0].status, VerifyStatus::Fixed);
    }

    // What verifying says, word for word, as English has always said it.
    #[test]
    fn verification_reads_as_english_writes_it() {
        let said = |status: VerifyStatus| VerifiedFinding {
            id: "x".into(),
            title: ReportText::display_only("x"),
            status,
            before: None,
            after: None,
            note: None,
        };
        let mut out = Vec::new();
        for status in [VerifyStatus::Fixed, VerifyStatus::StillPresent, VerifyStatus::Unknown] {
            out.push(summary(&[said(status)], 0).to_string());
        }
        out.push(summary(&[said(VerifyStatus::Fixed)], 1).to_string());
        out.push(summary(&[said(VerifyStatus::Fixed), said(VerifyStatus::Fixed)], 2).to_string());
        out.push(
            summary(&[said(VerifyStatus::Fixed), said(VerifyStatus::StillPresent), said(VerifyStatus::Unknown)], 0)
                .to_string(),
        );
        out.push(summary(&[said(VerifyStatus::Fixed), said(VerifyStatus::Unknown)], 0).to_string());
        let before: Report = serde_json::from_str(include_str!("../../../fixtures/mssql-demo.report.json")).unwrap();
        let was = before.findings.iter().find(|finding| finding.id == "failing-query:263").unwrap().clone();
        let mut now = was.clone();
        out.push(still_present_note(&was, &now, &before).unwrap_or_default());
        let mut totals = before.clone();
        let w = totals.snapshot.workload.as_mut().unwrap();
        (w.windowed, w.source) = (false, "pg_stat_statements".into());
        totals.snapshot.connection = String::new();
        out.push(still_present_note(&was, &now, &totals).unwrap_or_default());
        totals.snapshot.workload.as_mut().unwrap().log = Some("Rails".into());
        out.push(still_present_note(&was, &now, &totals).unwrap_or_default());
        now.queries.clear();
        now.impact.score = was.impact.score * 0.2;
        now.impact.label = "1% of database time".into();
        out.push(still_present_note(&was, &now, &before).unwrap_or_default());
        for actionability in
            [culprit_model::finding::Actionability::History, culprit_model::finding::Actionability::Information]
        {
            now.actionability = actionability;
            out.push(still_present_note(&was, &now, &before).unwrap_or_default());
        }
        let mut after = before.clone();
        after.findings.clear();
        after.snapshot.workload = None;
        after.summary.no_workload = None;
        let ids = vec![was.id.to_string()];
        out.push(compare_reports(&before, &after, &ids).findings[0].note.as_deref().unwrap_or_default().to_owned());
        after.summary.no_workload = Some("Query Store is OFF on this database.".into());
        out.push(compare_reports(&before, &after, &ids).findings[0].note.as_deref().unwrap_or_default().to_owned());
        let mut later = before.clone();
        later.findings.clear();
        out.push(compare_reports(&later, &before, &ids).findings[0].note.as_deref().unwrap_or_default().to_owned());
        let window = "It is measured over the last 4 h 34 min of workload, which still includes runs from before the \
                      change. Check again once that window has moved past it, or scan with a shorter window.";
        let totals = "pg_stat_statements keeps running totals since its statistics were reset (4 h 34 min ago), so \
                      runs from before the change still count, and it stays listed. What changed, with Since at the \
                      ship time (`culprit changes <connection> --since <ship time>`), compares the runs since then \
                      with the runs before, from Culprit's scans.";
        let context = "retained as context. This does not demonstrate that a change was verified under representative \
                       load.";
        assert_eq!(
            out,
            [
                "Fixed: the new scan no longer reports it.".to_string(),
                "Still present in the new scan.".into(),
                "Can't tell from the new scan.".into(),
                "Fixed: the new scan no longer reports it. 1 new finding.".into(),
                "2 of 2 fixed. 2 new findings.".into(),
                "1 of 3 fixed; 1 still present; 1 can't be checked.".into(),
                "1 of 2 fixed; 1 can't be checked.".into(),
                window.into(),
                totals.into(),
                "It is measured from the Rails log Culprit read, which still includes runs from before the change. \
                 Scan again with a log written since."
                    .into(),
                "Smaller than before: 100% of runs fail → 1% of database time.".into(),
                format!("History: {context}"),
                format!("Information: {context}"),
                "The new scan has no query history (no statement statistics), so this can't be confirmed.".into(),
                "The new scan has no query history (Query Store is OFF on this database), so this can't be confirmed."
                    .into(),
                "The earlier scan didn't report it; the new one does.".into(),
            ]
        );
    }
}
