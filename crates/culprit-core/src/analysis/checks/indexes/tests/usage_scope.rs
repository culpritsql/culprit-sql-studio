use super::{Snapshot, unused_index, watched_long_enough};
use crate::analysis::checks::indexes::is_unused;
use culprit_model::check_evidence::{CheckEvidence, CheckStatus};
use {culprit_model::catalog::IndexUsageScope, culprit_model::reports::advice::CleanupKind};

fn snapshot() -> Snapshot {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!("../../../../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.taken_at = "2026-10-11T12:00:00Z".into();
    snapshot.server.started_at = Some("2026-10-01T12:00:00Z".into());
    snapshot.pressure.get_or_insert_with(Default::default).uptime_hours = Some(240.0);
    snapshot.foreign_keys.clear();
    let mut index = snapshot.indexes.iter().find(|index| !index.is_primary_key).unwrap().clone();
    index.name = "ix_scope_probe".into();
    index.columns = vec!["scope_probe".into()];
    index.include.clear();
    index.filter = None;
    index.is_primary_key = false;
    index.is_unique = false;
    index.is_clustered = false;
    index.is_disabled = false;
    index.partition_of = None;
    index.created_at_latest = None;
    index.reads = Some(0.0);
    index.writes = Some(10_000.0);
    index.size_bytes = Some(16.0 * 1024.0 * 1024.0);
    snapshot.indexes = vec![index];
    snapshot
}

#[test]
fn no_counted_reads_prove_disuse_only_where_every_reader_was_counted() {
    let mut snapshot = snapshot();
    assert!(watched_long_enough(&snapshot));
    for scope in [
        None,
        Some(IndexUsageScope::ConnectedMember),
        Some(IndexUsageScope::ObservedMembers),
        Some(IndexUsageScope::AllReadMembers),
    ] {
        snapshot.set_index_usage_scope(scope);
        let qualified = scope.is_some();
        assert_eq!(is_unused(&snapshot, &snapshot.indexes[0]), scope == Some(IndexUsageScope::AllReadMembers));
        assert_eq!(unused_index(&snapshot).len(), usize::from(qualified));
        let evidence = {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::evidence::assess_in(
                &[culprit_check_kit::evidence::requirements::Requirement::IndexHistory],
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        };
        assert_eq!(matches!(evidence, CheckEvidence::Available), qualified);
        if !qualified {
            assert!(matches!(evidence, CheckEvidence::Insufficient(_)));
        }
        assert_eq!(snapshot.indexes[0].reads, Some(0.0));
        assert_eq!(snapshot.indexes[0].writes, Some(10_000.0));
    }
    snapshot.indexes[0].reads = Some(17.0);
    assert!(!is_unused(&snapshot, &snapshot.indexes[0]), "positive usage never becomes absence");
    snapshot.indexes[0].reads = Some(0.0);
    snapshot.server.started_at = Some("2026-10-10T12:00:00Z".into());
    snapshot.pressure.as_mut().unwrap().uptime_hours = Some(24.0);
    assert!(!is_unused(&snapshot, &snapshot.indexes[0]), "global coverage does not invent a week of history");
}

#[test]
fn an_index_unread_on_one_server_is_reported_without_a_statement_and_not_at_all_when_nobody_says_where() {
    for scope in [
        None,
        Some(IndexUsageScope::ConnectedMember),
        Some(IndexUsageScope::ObservedMembers),
        Some(IndexUsageScope::AllReadMembers),
    ] {
        let mut snapshot = snapshot();
        snapshot.set_index_usage_scope(scope);
        let report = {
            let roster = culprit_portable_roster::builtin_subset(&[snapshot.server.engine.clone()]).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let qualified = scope.is_some();
        let everywhere = scope == Some(IndexUsageScope::AllReadMembers);
        let assessment = report.assessments.iter().find(|assessment| assessment.check == "unused-index").unwrap();
        assert_eq!(
            assessment.status,
            if qualified { CheckStatus::Findings } else { CheckStatus::InsufficientEvidence }
        );
        let advice = {
            let report: &crate::Report = &report;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::index_advice_in(&crate::ResolvedReport::resolve(report, &roster).unwrap())
        };
        let unused = advice.cleanups.iter().filter(|cleanup| cleanup.kind == CleanupKind::Unused).collect::<Vec<_>>();
        assert_eq!(unused.len(), usize::from(qualified));
        if qualified {
            let profile = crate::analysis::test_engine_access(&report.snapshot).profile();
            let finding = report.findings.iter().find(|finding| finding.check == "unused-index").unwrap();
            let of_finding = finding.fix.as_ref().and_then(|fix| fix.sql.as_ref());
            for sql in [unused[0].sql.as_ref(), of_finding] {
                let runs = crate::test_support::granted_suggested(profile, sql);
                assert_eq!(runs.is_some_and(|sql| sql.contains("DISABLE")), everywhere, "{scope:?}");
            }
            let caveat = "If you have replicas, check them too before you drop it.";
            assert_eq!(unused[0].caveats.iter().any(|said| *said == caveat), !everywhere);
            assert_eq!(finding.summary.ends_with(caveat), !everywhere);
            let note = &report.summary.index_notes[0];
            assert_eq!(
                (note.finding.as_ref(), note.text.contains("on this server")),
                (Some(&finding.id), scope == Some(IndexUsageScope::ConnectedMember))
            );
        } else {
            assert!(advice.cleanups.is_empty());
            assert!(assessment.reason.is_some());
            assert!(report.summary.index_notes.iter().all(|note| note.finding.is_none()));
        }
        assert_eq!(report.snapshot.indexes[0].writes, Some(10_000.0));
    }
}

#[test]
fn both_unused_requires_observed_zero_and_a_full_week_for_both_indexes_in_either_order() {
    let mut snapshot = snapshot();
    snapshot.set_index_usage_scope(Some(IndexUsageScope::AllReadMembers));
    let narrow = snapshot.indexes[0].clone();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let mut report = crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
    let access = culprit_model::engine_access::EngineAccess::admitted(owner);
    for exact in [true, false] {
        let mut keeper = narrow.clone();
        keeper.name = "ix_keeper".into();
        if !exact {
            keeper.columns.push("region".into());
        }
        let shape = if exact { CleanupKind::Duplicate } else { CleanupKind::Prefix };
        for (reads, created, expected) in [
            (Some(0.0), None, CleanupKind::Unused),
            (None, None, shape),
            (Some(0.0), Some("2026-10-10T12:00:00Z"), shape),
        ] {
            let mut covered = narrow.clone();
            covered.reads = reads;
            covered.created_at_latest = created.map(str::to_owned);
            report.snapshot.indexes = vec![covered, keeper.clone()];
            for _ in 0..2 {
                let advice =
                    crate::analysis::index_advice_in(&crate::ResolvedReport::resolve(&report, &roster).unwrap());
                let action = advice.cleanups.iter().find(|action| action.index == narrow.name).unwrap();
                assert_eq!(action.other.as_deref(), Some(keeper.name.as_str()));
                assert_eq!(action.kind, expected, "exact {exact}, reads {reads:?}, latest creation {created:?}");
                if expected != CleanupKind::Unused {
                    let shape_reason = if exact {
                        culprit_model::t!("view.advisor.cleanup.duplicate", other = &keeper.name)
                    } else {
                        culprit_model::t!("view.advisor.cleanup.prefix", other = &keeper.name)
                    };
                    assert_eq!(action.reason, shape_reason);
                }
                assert!(
                    crate::test_support::granted_suggested(access.profile(), action.sql.as_ref())
                        .is_some_and(|sql| sql.contains("DISABLE"))
                );
                report.snapshot.indexes.reverse();
            }
        }
    }
}

#[test]
fn overlapping_index_identity_includes_schema_and_table_in_either_catalog_order() {
    let mut snapshot = snapshot();
    snapshot.set_index_usage_scope(Some(IndexUsageScope::AllReadMembers));
    let mut archive = snapshot.table("shop", "orders").unwrap().clone();
    archive.schema = "archive".into();
    snapshot.tables.push(archive);
    let mut probe = snapshot.indexes.remove(0);
    probe.columns = vec!["scope_probe".into(), "region".into()];
    probe.reads = Some(5.0);
    let identities = [("shop", "customers"), ("shop", "orders"), ("archive", "orders")];
    for (schema, table) in identities {
        probe.schema = schema.into();
        probe.table = table.into();
        let mut wider = probe.clone();
        wider.name = "ix_scope_alternative".into();
        wider.columns = vec!["scope_probe".into(), "kind".into(), "region".into()];
        wider.reads = Some(100_000.0);
        snapshot.indexes.extend([probe.clone(), wider]);
    }
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    for _ in 0..2 {
        let report = crate::analysis::analyze_admitted(snapshot.clone(), &[], &roster, owner).unwrap();
        let advice = crate::analysis::index_advice_in(&crate::ResolvedReport::resolve(&report, &roster).unwrap());
        let overlaps: Vec<_> = advice.cleanups.iter().filter(|action| action.kind == CleanupKind::Overlap).collect();
        assert_eq!(overlaps.len(), identities.len());
        let mut linked = std::collections::BTreeSet::new();
        for (schema, table) in identities {
            let item = overlaps.iter().find(|action| action.schema == schema && action.table == table).unwrap();
            assert_eq!(item.index, probe.name);
            assert_eq!(item.other.as_deref(), Some("ix_scope_alternative"));
            let id = item.finding_id.as_deref().expect("each measured overlap has its own finding");
            assert!(linked.insert(id));
            assert!(report.findings.iter().any(|finding| finding.id.as_str() == id));
        }
        snapshot.indexes.reverse();
    }
}

#[test]
fn zero_or_rare_usage_on_one_server_names_the_index_without_a_statement() {
    for reads in [0.0, 5.0] {
        let mut snapshot = snapshot();
        snapshot.indexes[0].columns = vec!["scope_probe".into(), "region".into()];
        snapshot.indexes[0].reads = Some(reads);
        let mut wider = snapshot.indexes[0].clone();
        wider.name = "ix_scope_alternative".into();
        wider.columns = vec!["scope_probe".into(), "kind".into(), "region".into()];
        wider.reads = Some(100_000.0);
        snapshot.indexes.push(wider);
        snapshot.set_index_usage_scope(Some(IndexUsageScope::AllReadMembers));
        let qualified = {
            let report: &crate::Report = &{
                let snapshot = snapshot.clone();
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            };
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::index_advice_in(&crate::ResolvedReport::resolve(report, &roster).unwrap())
        };
        assert!(qualified.cleanups.iter().any(|cleanup| {
            cleanup.index == "ix_scope_probe"
                && cleanup.sql.is_some()
                && cleanup.kind == if reads == 0.0 { CleanupKind::Unused } else { CleanupKind::Overlap }
        }));
        for scope in [None, Some(IndexUsageScope::ConnectedMember), Some(IndexUsageScope::ObservedMembers)] {
            snapshot.set_index_usage_scope(scope);
            let report = {
                let snapshot = snapshot.clone();
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            };
            let cleanups = {
                let report: &crate::Report = &report;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                crate::analysis::index_advice_in(&crate::ResolvedReport::resolve(report, &roster).unwrap())
            }
            .cleanups;
            assert_eq!(report.snapshot.indexes[0].reads, Some(reads));
            let assessment =
                report.assessments.iter().find(|assessment| assessment.check == "overlapping-index").unwrap();
            if scope.is_none() {
                assert!(cleanups.is_empty());
                assert_eq!(assessment.status, CheckStatus::InsufficientEvidence);
                continue;
            }
            let kind = if reads == 0.0 { CleanupKind::Unused } else { CleanupKind::Overlap };
            assert_eq!(cleanups.iter().map(|it| (it.kind, it.sql.is_some())).collect::<Vec<_>>(), [(kind, false)]);
            assert_eq!(assessment.status == CheckStatus::Findings, kind == CleanupKind::Overlap);
        }
    }
}

#[test]
fn incomplete_usage_does_not_remove_catalog_proven_duplicate_cleanup() {
    let mut snapshot = snapshot();
    snapshot.set_index_usage_scope(Some(IndexUsageScope::ConnectedMember));
    let mut twin = snapshot.indexes[0].clone();
    twin.name = "ix_scope_twin".into();
    snapshot.indexes.push(twin);
    let advice = {
        let report: &crate::Report = &{
            let roster = culprit_portable_roster::builtin_subset(&[snapshot.server.engine.clone()]).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        crate::analysis::index_advice_in(&crate::ResolvedReport::resolve(report, &roster).unwrap())
    };
    // Nobody read the one that stays either, here at least: that one has nothing to run.
    let listed: Vec<_> = advice.cleanups.iter().map(|it| (it.kind, it.sql.is_some())).collect();
    assert_eq!(listed.len(), 2);
    assert!(listed.contains(&(CleanupKind::Duplicate, true)) && listed.contains(&(CleanupKind::Unused, false)));
}

#[test]
fn current_member_totals_with_old_epochs_do_not_authorize_global_cleanup_after_historical_membership_loss() {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!("../../../../../../../fixtures/yugabyte-demo.json")).unwrap();
    snapshot.taken_at = "2026-10-11T12:00:00Z".into();
    snapshot.server.started_at = Some("2020-01-01T00:00:00Z".into());
    let mut index = snapshot.indexes.iter().find(|index| !index.is_primary_key).unwrap().clone();
    index.reads = Some(0.0);
    index.size_bytes = Some(16.0 * 1024.0 * 1024.0);
    index.counters_since = Some("2026-10-01T00:00:00Z".into());
    index.created_at_latest = None;
    snapshot.indexes = vec![index];
    snapshot.foreign_keys.clear();
    snapshot.set_index_usage_scope(Some(IndexUsageScope::ObservedMembers));
    let usage =
        snapshot.sources.iter_mut().find(|source| source.source == crate::source_id::DOCDB_INDEX_USAGE).unwrap();
    usage.state = culprit_model::coverage::SourceState::Collected;
    usage.reason = None;
    snapshot.server.missing.retain(|missing| missing.capability != culprit_model::Capability::IndexUsage);
    snapshot.server.capabilities.push(culprit_model::Capability::IndexUsage);

    assert!(watched_long_enough(&snapshot), "the current contributors' old epochs establish a week of counters");
    assert!(!is_unused(&snapshot, &snapshot.indexes[0]), "a departed member can hold unobserved reads");
    let report = {
        let roster = culprit_portable_roster::builtin_subset(&[snapshot.server.engine.clone()]).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let assessment = report.assessments.iter().find(|assessment| assessment.check == "unused-index").unwrap();
    assert_eq!(assessment.status, CheckStatus::Findings);
    let finding = report.findings.iter().find(|finding| finding.check == "unused-index").unwrap();
    assert!(finding.title.ends_with("had no reads on the cluster's current nodes"), "{}", finding.title);
    assert!(finding.fix.as_ref().is_some_and(|fix| fix.sql.is_none()));
    let advice = {
        let report: &crate::Report = &report;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        crate::analysis::index_advice_in(&crate::ResolvedReport::resolve(report, &roster).unwrap())
    };
    assert_eq!(advice.cleanups.iter().map(|it| it.sql.is_some()).collect::<Vec<_>>(), [false]);
    assert_eq!(report.snapshot.indexes[0].reads, Some(0.0));
}
