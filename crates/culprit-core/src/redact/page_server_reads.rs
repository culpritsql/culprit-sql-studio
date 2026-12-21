#[cfg(test)]
mod tests {
    use crate::SnapshotDraft;
    use culprit_model::identity::{NativeIdentity, NativePlanIdentity, NativeQueryIdentity};
    use culprit_mssql_portable::reports::page_reads::{
        PageServerReadAvailability, PageServerReadStatistics, PageServerReadSummary,
    };

    fn original() -> SnapshotDraft {
        let mut snapshot: SnapshotDraft =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let plan = snapshot
            .workload
            .as_mut()
            .unwrap()
            .queries
            .iter_mut()
            .find_map(|query| query.plans.first_mut())
            .expect("a retained plan variant");
        plan.page_server_reads = Some(Box::new(PageServerReadSummary::NativeFragment {
            native: Some(
                NativeIdentity::new("password=PAGE-SERVER-PRIVATE").qualified("path", "/private/PAGE-SERVER-PRIVATE"),
            ),
            executions: "9007199254740993".into(),
            statistics: Box::new(PageServerReadStatistics {
                availability: PageServerReadAvailability::Available,
                last_pages: Some("9007199254740993".into()),
                ..Default::default()
            }),
        }));
        snapshot
    }

    fn first_summary(snapshot: &SnapshotDraft) -> &PageServerReadSummary {
        snapshot
            .workload
            .as_ref()
            .unwrap()
            .queries
            .iter()
            .flat_map(|query| &query.plans)
            .find_map(|plan| plan.page_server_reads.as_deref())
            .unwrap()
    }

    #[test]
    fn sharing_removes_private_lookup_identity_and_keeps_exact_statistics_idempotently() {
        let roster = culprit_portable_roster::builtin_roster();
        let original = original();
        assert!(first_summary(&original).is_valid());
        let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
        assert!(!serde_json::to_string(&shared).unwrap().contains("PAGE-SERVER-PRIVATE"));
        assert!(matches!(first_summary(&shared), PageServerReadSummary::NativeFragment { native: None, .. }));
        assert_eq!(first_summary(&shared).statistics().last_pages.as_deref(), Some("9007199254740993"));
        assert_eq!(
            serde_json::to_value(
                crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()
            )
            .unwrap(),
            serde_json::to_value(&shared).unwrap()
        );
    }

    #[test]
    fn a_portable_only_owner_cannot_publish_sql_server_data_even_with_the_same_profile() {
        static OTHER: culprit_model::EngineId = culprit_model::EngineId::from_static("portable-share");
        let builtins = culprit_portable_roster::builtin_roster();
        let sql = builtins.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let profile = Box::leak(Box::new(culprit_model::Profile { id: &OTHER, ..*sql.spec() }));
        let roster = culprit_model::Roster::new([&*profile], &[]).unwrap();
        let portable = crate::native_spec(roster.require(&OTHER).unwrap());
        let mut summary = first_summary(&original()).clone();
        assert!(summary.is_valid());
        assert!(portable.snapshot_redaction().page_server_reads(&mut summary).is_err());
        assert!(!portable.source_vocabulary().recognizes_public_setting("database", "compatibility_level"));
        let registered = crate::native_spec(sql);
        assert!(registered.source_vocabulary().recognizes_public_setting("database", "compatibility_level"));
        registered.snapshot_redaction().page_server_reads(&mut summary).unwrap();
        assert!(matches!(summary, PageServerReadSummary::NativeFragment { native: None, .. }));
    }

    #[test]
    fn a_bad_summary_does_not_skip_other_plans_or_duplicate_the_query_store_gap() {
        let mut original = original();
        let query = original.workload.as_mut().unwrap().queries.iter_mut().find(|q| !q.plans.is_empty()).unwrap();
        let mut good = query.plans[0].clone();
        good.compiled = Some("PAGE-SERVER-PRIVATE-parameter".into());
        good.native_identity = Some(NativePlanIdentity {
            plan_id: "PAGE-SERVER-PRIVATE-plan".into(),
            query: NativeQueryIdentity { query_id: "PAGE-SERVER-PRIVATE-query".into(), qualifiers: Default::default() },
            qualifiers: Default::default(),
        });
        let mut bad = good.clone();
        let Some(PageServerReadSummary::NativeFragment { statistics, .. }) = bad.page_server_reads.as_deref_mut()
        else {
            unreachable!()
        };
        statistics.last_pages = Some("-1".into());
        query.plans = vec![bad.clone(), good, bad];
        let roster = culprit_portable_roster::builtin_roster();
        let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
        let plans = &shared.queries().iter().find(|q| !q.plans.is_empty()).unwrap().plans;
        assert!(plans.iter().all(|plan| plan.compiled.is_none() && plan.native_identity.is_none()));
        assert!(plans[0].page_server_reads.is_none() && plans[2].page_server_reads.is_none());
        let summary = plans[1].page_server_reads.as_deref().unwrap();
        assert!(matches!(summary, PageServerReadSummary::NativeFragment { native: None, .. }));
        assert_eq!(summary.statistics().last_pages.as_deref(), Some("9007199254740993"));
        let gaps = shared.notes.iter().filter(|note| note.collector == crate::source_id::QUERY_STORE);
        assert_eq!(
            gaps.filter(|note| note.message.message() == culprit_model::message!("view.page_server_reads.invalid"))
                .count(),
            1
        );
        assert!(!serde_json::to_string(&shared).unwrap().contains("PAGE-SERVER-PRIVATE"));
    }

    #[test]
    fn redaction_does_not_repair_invalid_original_statistics_or_identity() {
        let roster = culprit_portable_roster::builtin_roster();
        for invalid_identity in [true, false] {
            let mut original = original();
            let plan = original
                .workload
                .as_mut()
                .unwrap()
                .queries
                .iter_mut()
                .find_map(|query| query.plans.first_mut())
                .unwrap();
            let PageServerReadSummary::NativeFragment { native, statistics, .. } =
                plan.page_server_reads.as_mut().unwrap().as_mut()
            else {
                unreachable!()
            };
            if invalid_identity {
                native.as_mut().unwrap().id.clear();
            } else {
                statistics.last_pages = Some("-1".into());
            }
            let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
            assert!(
                shared
                    .workload
                    .as_ref()
                    .unwrap()
                    .queries
                    .iter()
                    .flat_map(|query| &query.plans)
                    .all(|plan| plan.page_server_reads.is_none())
            );
            let outcome = shared.sources.iter().find(|source| source.source == crate::source_id::QUERY_STORE).unwrap();
            assert_eq!(outcome.state, culprit_model::coverage::SourceState::Unavailable);
            assert_eq!(outcome.reason_text(), Some(culprit_model::t!("view.page_server_reads.invalid").as_str()));
            assert_eq!(
                serde_json::to_value(
                    crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()
                )
                .unwrap(),
                serde_json::to_value(&shared).unwrap()
            );
        }
    }
}
