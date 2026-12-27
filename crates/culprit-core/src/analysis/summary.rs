//! Core adapter binding `SnapshotDraft` projections to `culprit_checks::summary`.

use crate::{Finding, SnapshotDraft as Snapshot};
use culprit_checks::summary::{SummaryInput, workload};
use culprit_model::finding::Summary;

pub fn summarize_in(snapshot: &Snapshot, findings: &[Finding], engine: culprit_model::EngineAccess) -> Summary {
    let workload_assessment = snapshot.workload.as_ref().map(|workload| {
        workload::assess(
            workload,
            findings.iter().map(|finding| &finding.base),
            |facts| &facts.base,
            engine.profile(),
            &snapshot.settings,
        )
    });
    let input = SummaryInput {
        workload_assessment,
        workload: snapshot.workload.as_ref(),
        options: snapshot.options.as_ref(),
        profile: engine.profile(),
        interval_window_key: crate::own_policies(&engine.resolved().id()).waits.history.interval_window_key,
        no_workload: snapshot.no_workload_reason(),
        no_workload_capability: snapshot.missing_workload().map(|missing| missing.capability),
        no_workload_message: snapshot.no_workload_message(),
        index_notes: crate::analysis::indexes::notes::index_notes(snapshot, findings, engine),
        index_counting: crate::analysis::indexes::notes::index_counting(snapshot, engine),
        foreign_key_indexes: crate::analysis::indexes::notes::foreign_key_indexes(snapshot, engine),
        storage: crate::analysis::dashboard::storage_reading(snapshot, findings, engine),
        new_plans: crate::analysis::dashboard::new_plans(snapshot, engine),
        table_ddls: crate::snapshot_table_ddls_for(snapshot, engine),
        index_usage: culprit_checks::summary::index_usage(
            engine,
            &snapshot.server.database,
            snapshot.indexes.iter().map(|index| &index.base),
            snapshot.queries(),
        ),
    };
    culprit_checks::summary::summarize(input, findings.iter().map(|finding| &finding.base))
}

#[cfg(test)]
mod index_usage_tests;

#[cfg(test)]
mod window_tests {

    use crate::analysis::waits::snapshot_with;

    /// A scan with `--window 6h` reads about six hours of Query Store intervals, and the headline says so.
    #[test]
    fn the_headline_names_an_hours_window() {
        let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        let workload = snapshot.workload.as_mut().expect("fixture has a workload");
        workload.windowed = true;
        workload.window_hours = Some(6.0);
        assert_eq!(
            {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::summarize_in(
                    snapshot,
                    &[],
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            }
            .headline,
            "Nothing stands out over the last 6 hours."
        );
    }

    /// Query Store keeps whole hourly intervals, so `--window 6h` reads the interval it starts in too: the headline names
    /// the window asked for, and the rounding.
    #[test]
    fn the_headline_names_the_window_asked_for_and_the_rounding() {
        let mut snapshot = snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        snapshot.options =
            Some(culprit_model::snapshot_options::SnapshotOptions::default().with_window_minutes(360).unwrap());
        let workload = snapshot.workload.as_mut().expect("fixture has a workload");
        workload.windowed = true;
        workload.window_hours = Some(6.9);
        assert_eq!(
            {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::summarize_in(
                    snapshot,
                    &[],
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            }
            .headline,
            "Nothing stands out over the last 6 hours (Query Store keeps whole intervals, so this covers 7)."
        );
        // Rounding that doesn't show isn't mentioned.
        snapshot.workload.as_mut().unwrap().window_hours = Some(6.3);
        assert_eq!(
            {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::summarize_in(
                    snapshot,
                    &[],
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            }
            .headline,
            "Nothing stands out over the last 6 hours."
        );
        // Less data than asked for: what it covers.
        snapshot.workload.as_mut().unwrap().window_hours = Some(2.0);
        assert_eq!(
            {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::summarize_in(
                    snapshot,
                    &[],
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            }
            .headline,
            "Nothing stands out over the last 2 hours."
        );
    }

    /// Every headline, word for word, as English has always said it: how many opportunities, what the top ones account for,
    /// and the findings on statements that stopped running.
    #[test]
    fn every_headline_reads_as_english_writes_it() {
        let snapshot = snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        let q = |i: usize| snapshot.queries()[i].id.clone();
        let on = |id: &str, queries: &[String], inactive: bool| {
            let mut f = crate::analysis::support::finding(
                "heavy-query",
                id,
                culprit_model::finding::Category::Queries,
                crate::analysis::support::subject(culprit_model::finding::SubjectKind::Query, id),
            );
            f.queries = queries
                .iter()
                .map(|q| culprit_model::finding::QueryRef { id: q.clone(), plan_node: None, note: None })
                .collect();
            f.inactive = inactive;
            f
        };
        let said = |findings: &[crate::Finding]| { let snapshot: &crate::SnapshotDraft = &snapshot; let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap(); let owner = roster.require(&snapshot.server.engine).unwrap(); crate::analysis::summarize_in(snapshot, findings, culprit_model::engine_access::EngineAccess::admitted(owner)) }.headline;
        let active = on("a", &[q(0)], false);
        let other = on("b", &[q(1)], false);
        let stopped = on("c", &[q(2)], true);
        let stopped_too = on("d", &[q(3)], true);
        let unnamed = on("e", &[], true);
        let unnamed_too = on("f", &[], true);
        let top = "The top ones account for 22.2 s of database time over the last 5 hours (54%).";
        for (findings, want) in [
            (vec![active.clone()], format!("1 opportunity. {top}")),
            (
                vec![active.clone(), other.clone()],
                "2 opportunities. The top ones account for 28.9 s of database time over the last 5 hours (71%).".into(),
            ),
            (
                vec![active.clone(), stopped.clone()],
                format!("1 opportunity. {top} 1 more statement stopped running: a deploy may have changed it."),
            ),
            (
                vec![active.clone(), stopped.clone(), stopped_too.clone()],
                format!("1 opportunity. {top} 2 more statements stopped running: a deploy may have changed them."),
            ),
            (
                vec![active.clone(), unnamed.clone()],
                format!(
                    "1 opportunity. {top} 1 more finding rests on statements that stopped running: a deploy may have \
                     changed them."
                ),
            ),
            (
                vec![active.clone(), unnamed.clone(), unnamed_too.clone()],
                format!(
                    "1 opportunity. {top} 2 more findings rest on statements that stopped running: a deploy may have \
                     changed them."
                ),
            ),
            (
                vec![active.clone(), stopped.clone(), unnamed.clone()],
                format!(
                    "1 opportunity. {top} 1 more statement stopped running, and 1 more finding rests on statements \
                     that did: a deploy may have changed them."
                ),
            ),
            (
                vec![stopped.clone(), stopped_too.clone(), unnamed.clone(), unnamed_too.clone()],
                "Nothing stands out over the last 5 hours. 2 more statements stopped running, and 2 more findings rest \
                 on statements that did: a deploy may have changed them."
                    .into(),
            ),
        ] {
            assert_eq!(said(&findings), want);
        }
        // Shares of entries cached at different times are no amount over one period: the share and its window.
        let mut cached = snapshot.clone();
        cached.workload.as_mut().unwrap().hourly_time_ms = Some(1_000.0);
        assert_eq!(
            {
                let snapshot: &crate::SnapshotDraft = &cached;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::summarize_in(
                    snapshot,
                    std::slice::from_ref(&active),
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            }
            .headline,
            "1 opportunity. The top ones account for 54% of database time over the last 5 hours."
        );
        let mut none = snapshot.clone();
        none.workload = None;
        assert_eq!(
            {
                let snapshot: &crate::SnapshotDraft = &none;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::summarize_in(
                    snapshot,
                    &[],
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            }
            .headline,
            "Nothing stands out in the tables, indexes and settings; this scan has no query history."
        );
        assert_eq!(
            {
                let snapshot: &crate::SnapshotDraft = &none;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::summarize_in(
                    snapshot,
                    std::slice::from_ref(&active),
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                )
            }
            .headline,
            "1 opportunity."
        );
    }

    #[test]
    fn index_usage_resolves_unqualified_plan_objects_against_catalog_indexes_unambiguously() {
        let mut s: crate::SnapshotDraft =
            serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
        let target_idx = s.indexes.iter().find(|i| !i.is_primary_key).unwrap().clone();
        let q = &mut s.workload.as_mut().unwrap().queries[0];
        let mut plan = q.plan.clone().unwrap();
        crate::analysis::plan_fixture::edit(&mut plan, |plan| plan.root.op = "Index Scan".into());
        // PostgreSQL EXPLAIN often emits unqualified `Relation Name`: `"orders"` with `"Index Name"`.
        crate::analysis::plan_fixture::edit(&mut plan, |plan| {
            plan.root.object = Some(target_idx.table.clone());
            plan.root.index = Some(target_idx.name.clone());
            plan.root.children.clear();
        });
        q.plan = Some(plan);
        let q_id = q.id.clone();

        let summary = {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::summarize_in(snapshot, &[], culprit_model::engine_access::EngineAccess::admitted(owner))
        };
        let matched = summary.index_usage.iter().find(|usage| usage.query_id == q_id).unwrap();
        assert_eq!(matched.schema, target_idx.schema);
        assert_eq!(matched.table, target_idx.table);
        assert_eq!(matched.index, target_idx.name);
        assert_eq!(matched.ops, ["Index Scan"]);
    }
}
