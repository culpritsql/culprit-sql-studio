//! Core fixture tests for portable presentation refinement rules in `culprit_checks::refine::presentation`.

use super::RefineFixture;
use culprit_checks::refine::RefinePolicy::Presentation as Rule;
use culprit_checks::refine::presentation::Policy;

#[cfg(test)]
mod tests {
    use super::{Policy, RefineFixture, Rule};
    use crate::SnapshotDraft as Snapshot;
    #[test]
    fn absolute_cost_replaces_a_share_title_but_keeps_observed_wasted_reads() {
        use crate::analysis::queries::heavy_query::heavy_query;

        for (text, replace_title) in
            [("SELECT count(*) FROM orders", true), ("SELECT id FROM orders WHERE status = $1", false)]
        {
            let mut snapshot: Snapshot =
                serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap();
            let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
            query.text = text.into();
            query.logical_reads = Some(query.executions * 10_000.0);
            query.rows = Some(0.0);
            let id = query.id.clone();
            let original = heavy_query(&snapshot)
                .into_iter()
                .find(|finding| finding.subject.name == id)
                .expect("a heavy statement");
            let mut findings = vec![original.clone()];
            let trace = Rule(Policy::AbsoluteCost).refine_fixture_traced(&snapshot, &mut findings);
            assert_eq!(trace.len(), 1, "{text}");
            let measured = &findings[0];
            assert_eq!(measured.title != original.title, replace_title, "{text}");
            assert_eq!(measured.impact.db_time_share, original.impact.db_time_share);
            assert_ne!(measured.summary, original.summary);
            // Direct check output has display text only. Refinement must also
            // replace the recorded title when the caller supplied a message.
            assert_eq!(measured.facts.base.messages.title.is_some(), original.facts.base.messages.title.is_some());
            let mut recorded = vec![original.clone()];
            recorded[0].facts.base.messages.title = Some(culprit_model::i18n::Message::from(original.title.as_str()));
            Rule(Policy::AbsoluteCost).refine_fixture(&snapshot, &mut recorded);
            let title = recorded[0].facts.base.messages.title.as_ref().unwrap();
            assert_eq!(title.render(), measured.title);
            assert_eq!(recorded[0].title, measured.title);

            let mut unmatched = vec![original];
            unmatched[0].impact.db_time_share = Some(0.0);
            assert!(Rule(Policy::AbsoluteCost).refine_fixture_traced(&snapshot, &mut unmatched).is_empty());
        }
    }

    #[test]
    fn presentation_refine_keeps_recorded_finding_messages_in_sync_with_rendered_prose() {
        let s: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&s.server.engine)).unwrap();
        let owner = roster.require(&s.server.engine).unwrap();
        let report = crate::analysis::analyze_admitted(s.clone(), &[], &roster, owner).unwrap();
        let mut f = report.findings[0].clone();

        let prefix = format!("[{}].[dbo].[orders]", s.server.database);
        let initial_title = culprit_model::message!(
            "check.failing_query.title.fails_with",
            handle = format!("Query on {prefix}"),
            tense = "present",
            how_often = "share",
            share = culprit_model::i18n::MessageValue::Percent(0.28),
            error = culprit_model::i18n::MessageValue::EngineError("1205 lock wait timeout".into())
        );
        let initial_summary = culprit_model::i18n::Message::paragraph(vec![
            culprit_model::message!(
                "check.failing_query.summary.errors_recent",
                failed = culprit_model::i18n::MessageValue::Count(12.0),
                error = culprit_model::i18n::MessageValue::EngineError(format!("error on {prefix}"))
            ),
            culprit_model::message!("check.failing_query.summary.cost"),
        ]);
        f.facts.base.refine_role = None;
        f.title = initial_title.render();
        f.summary = initial_summary.render();
        f.facts.base.messages.title = Some(initial_title);
        f.facts.base.messages.summary = Some(initial_summary);

        let mut findings = vec![f];
        Rule(Policy::AbsoluteCost).refine_fixture(&s, &mut findings);
        Rule(Policy::Names).refine_fixture(&s, &mut findings);

        let refined = &findings[0];
        let recorded_summary = refined.facts.base.messages.summary.as_ref().expect("recorded summary");
        let recorded_title = refined.facts.base.messages.title.as_ref().expect("recorded title");
        assert_eq!(recorded_summary.render(), refined.summary);
        assert_eq!(recorded_title.render(), refined.title);
        assert!(!refined.title.contains(&format!("[{}].", s.server.database)));
        assert!(!refined.summary.contains(&format!("[{}].", s.server.database)));

        let resolved = crate::ResolvedSnapshot::resolve(&s, &roster).unwrap();
        let redacted = crate::redact::redact_finding_in(refined, &resolved).unwrap();
        assert!(redacted.summary.starts_with("The associated statements used "), "{}", redacted.summary);
        assert!(redacted.summary.contains("[redacted]"), "{}", redacted.summary);
        assert!(!redacted.summary.contains("error on"), "{}", redacted.summary);
        assert!(redacted.title.contains("[redacted]"), "{}", redacted.title);
        assert!(!redacted.title.contains("1205 lock wait timeout"), "{}", redacted.title);
    }
}
