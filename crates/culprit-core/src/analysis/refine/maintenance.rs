//! Core fixture tests for portable maintenance refinement rules in `culprit_checks::refine::maintenance`.

use super::{Finding, FindingCause, PolicyRule, RefineFixture, Severity, SubjectKind, retention_slot_proofs, support};
use crate::SnapshotDraft as Snapshot;
use culprit_checks::refine::RefinePolicy;
use culprit_checks::refine::maintenance::{COMPILES, Evidence, Policy, SlotHold, decide, slot_holds};
use culprit_model::finding::FindingRole;
use culprit_model::key;
use culprit_model::{finding::CatalogObjectRef, refinement::RefinementOutcome, resources::CleanupHolder};

#[allow(non_snake_case)]
fn Rule(policy: Policy) -> PolicyRule {
    PolicyRule(RefinePolicy::Maintenance(policy))
}

fn retention_proofs(snapshot: &Snapshot, findings: &[Finding]) -> Vec<SlotHold> {
    slot_holds(&retention_slot_proofs(snapshot), findings)
}

#[cfg(test)]
mod tests {
    use super::{
        COMPILES, CatalogObjectRef, CleanupHolder, Evidence, Finding, FindingCause, FindingRole, Policy, RefineFixture,
        RefinementOutcome, Rule, Severity, SubjectKind, decide, key, retention_proofs, support,
    };
    use crate::SnapshotDraft as Snapshot;
    use culprit_model::finding::Category;
    use culprit_model::resources::OpenTransaction;
    fn repair(finding: &Finding, snapshot: &Snapshot) -> Option<String> {
        let roster = culprit_portable_roster::builtin_roster();
        let profile = roster.require(&snapshot.server.engine).unwrap().spec();
        let repair = finding.fix.as_ref()?.sql.as_ref()?;
        Some(repair.render(culprit_model::AdviceDisclosure::Granted, profile.dialect(), profile.grammar()).unwrap())
    }

    fn slot() -> (Snapshot, Vec<Finding>) {
        let mut s: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap();
        crate::analysis::retention_fixture::install(
            &mut s,
            OpenTransaction {
                holder: CleanupHolder::ReplicationSlot,
                session: "consumer_a".into(),
                xid_age: Some(2_000_000.0),
                ..Default::default()
            },
        );
        let finding = |check: &str| {
            let mut f = support::finding(
                check,
                "consumer_a",
                Category::Maintenance,
                support::subject(SubjectKind::Database, "consumer_a"),
            );
            f.facts.cleanup_holder = Some("consumer_a".into());
            let holder = &s.pressure.as_ref().unwrap().native.retention.as_ref().unwrap().holders[0];
            f.facts.cleanup_horizon = Some(culprit_postgres_knowledge::retention::CleanupHorizon::Data);
            f.facts.cleanup_retention_key = Some(holder.key().unwrap());
            f
        };
        let mut replica = finding("replica-lag");
        replica.facts.refine_role = Some(FindingRole::ReplicaLag);
        let mut cleanup = finding("held-cleanup");
        cleanup.facts.refine_role = Some(FindingRole::HeldCleanup);
        let findings = vec![cleanup, replica];
        (s, findings)
    }
    #[test]
    fn cleanup_relationship_uses_the_holder_instead_of_the_title() {
        let (s, mut findings) = slot();
        findings[0].title = "A translated observation without the original prefix".into();
        let decisions = decide(Policy::Slot, &s.tables, &retention_proofs(&s, &findings), &findings, {
            let engine_id = s.server.engine.clone();
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            owner.spec().dialect()
        });
        assert_eq!(decisions.len(), 1);
        let trace = Rule(Policy::Slot).refine_fixture_traced(&s, &mut findings);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "replica-lag:consumer_a");
        assert!(findings[0].summary.contains("holds VACUUM back by 2.0M transactions"));
        assert!(matches!(&trace[0].outcome,RefinementOutcome::Absorbed {into} if **into==*findings[0].id));
    }
    #[test]
    fn a_title_alone_cannot_turn_a_session_into_a_replication_slot() {
        let (mut s, mut findings) = slot();
        s.pressure.as_mut().unwrap().native.retention.as_mut().unwrap().holders[0].holder = CleanupHolder::Session;
        findings[0].title = "Replication slot consumer_a holds VACUUM back".into();
        assert!(
            decide(Policy::Slot, &s.tables, &retention_proofs(&s, &findings), &findings, {
                let engine_id = s.server.engine.clone();
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
                let owner = roster.require(&engine_id).unwrap();
                owner.spec().dialect()
            })
            .is_empty()
        );
        Rule(Policy::Slot).refine_fixture(&s, &mut findings);
        assert_eq!(findings.len(), 2);
    }
    #[test]
    fn catalog_only_horizons_do_not_claim_to_hold_back_every_application_table() {
        let (mut s, mut findings) = slot();
        s.pressure.as_mut().unwrap().native.retention.as_mut().unwrap().holders[0].horizons[0].protects = vec![
            culprit_postgres_knowledge::retention::CleanupHorizon::Catalog,
            culprit_postgres_knowledge::retention::CleanupHorizon::SharedCatalog,
        ];
        findings[0].facts.cleanup_horizon = Some(culprit_postgres_knowledge::retention::CleanupHorizon::Catalog);
        Rule(Policy::Slot).refine_fixture(&s, &mut findings);
        assert!(findings[0].summary.contains("system-catalog cleanup"));
        assert!(!findings[0].summary.contains("any table, in any database"));
        assert!(findings[0].summary.contains("does not establish"));
    }

    #[test]
    fn only_the_oldest_slot_can_absorb_the_cleanup_it_holds_back() {
        let (mut snapshot, mut findings) = slot();
        let older = crate::analysis::retention_fixture::observation(
            &snapshot,
            &culprit_model::resources::OpenTransaction {
                holder: CleanupHolder::ReplicationSlot,
                session: "older_slot".into(),
                xid_age: Some(3_000_000.0),
                ..Default::default()
            },
        );
        let retention = snapshot.pressure.as_mut().unwrap().native.retention.as_mut().unwrap();
        retention.holders.push(older);
        assert!(retention.is_horizon_complete(culprit_model::resources::CleanupHorizon::Data));
        assert_eq!(retention.oldest_observed(culprit_model::resources::CleanupHorizon::Data)[0].name, "older_slot");
        assert!(retention_proofs(&snapshot, &findings).is_empty());
        let trace = Rule(Policy::Slot).refine_fixture_traced(&snapshot, &mut findings);
        assert!(trace.is_empty());
        assert_eq!(findings.len(), 2);
    }

    #[test]
    fn an_unknown_competing_distance_cannot_establish_a_unique_oldest_slot() {
        let (mut snapshot, findings) = slot();
        let other = crate::analysis::retention_fixture::observation(
            &snapshot,
            &culprit_model::resources::OpenTransaction {
                holder: CleanupHolder::ReplicationSlot,
                session: "unmeasured".into(),
                ..Default::default()
            },
        );
        let retention = snapshot.pressure.as_mut().unwrap().native.retention.as_mut().unwrap();
        retention.holders.push(other);
        retention.holders[1].horizons[0].transactions_behind = None;
        assert!(retention.is_valid());
        assert!(retention_proofs(&snapshot, &findings).is_empty());
        snapshot.pressure.as_mut().unwrap().native.retention.as_mut().unwrap().holders[1].horizons[0].protects =
            vec![culprit_model::resources::CleanupHorizon::Catalog];
        assert_eq!(retention_proofs(&snapshot, &findings).len(), 1);
    }

    #[test]
    fn partial_retention_or_tied_observations_cannot_be_folded_into_an_exclusive_cause() {
        let (mut snapshot, findings) = slot();
        snapshot.pressure.as_mut().unwrap().native.retention.as_mut().unwrap().sources[0].state =
            culprit_model::coverage::SourceState::Partial;
        assert!(
            decide(Policy::Slot, &snapshot.tables, &retention_proofs(&snapshot, &findings), &findings, {
                let engine_id = snapshot.server.engine.clone();
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
                let owner = roster.require(&engine_id).unwrap();
                owner.spec().dialect()
            })
            .is_empty()
        );
        snapshot.pressure.as_mut().unwrap().native.retention.as_mut().unwrap().sources[0].state =
            culprit_model::coverage::SourceState::Collected;
        let mut tied = snapshot.pressure.as_ref().unwrap().native.retention.as_ref().unwrap().holders[0].clone();
        tied.identity = culprit_model::identity::NativeIdentity::new("another-slot");
        tied.name = "another-slot".into();
        snapshot.pressure.as_mut().unwrap().native.retention.as_mut().unwrap().holders.push(tied);
        assert!(
            decide(Policy::Slot, &snapshot.tables, &retention_proofs(&snapshot, &findings), &findings, {
                let engine_id = snapshot.server.engine.clone();
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
                let owner = roster.require(&engine_id).unwrap();
                owner.spec().dialect()
            })
            .is_empty()
        );
    }

    // The metrics a rule carries or reads are found by what they are, in whatever language they were said.
    #[test]
    fn carried_metrics_are_found_by_key_in_another_language() {
        use culprit_model::{Metric, Unit};
        culprit_model::i18n::scope("fr", || {
            let (s, mut findings) = slot();
            findings[0].metrics = vec![
                Metric::said(key!("check.held_cleanup.metric.open"), 60_000.0, Unit::Ms),
                Metric::said(key!("check.held_cleanup.metric.behind"), 2_000_000.0, Unit::Count),
            ];
            assert_ne!(findings[0].metrics[1].label, "Transactions behind");
            Rule(Policy::Slot).refine_fixture(&s, &mut findings);
            let carried: Vec<_> = findings[0].metrics.iter().map(|m| m.key.as_str()).collect();
            assert_eq!(carried, [key!("check.held_cleanup.metric.behind")]);

            let compiles = |key: &str| Metric::said(key, 40.0, Unit::Count);
            let mut pressure = support::finding(
                "compile-pressure",
                "server",
                Category::Configuration,
                support::subject(SubjectKind::Database, "shop"),
            );
            pressure.facts.refine_role = Some(FindingRole::CompilePressure);
            pressure.metrics = vec![
                compiles(key!("check.compile_pressure.metric.compiles")),
                compiles(key!("check.compile_pressure.metric.per_minute")),
                compiles(key!("check.compile_pressure.metric.recompiles")),
            ];
            let mut cache = support::finding(
                "query-family",
                "plan-cache",
                Category::Queries,
                support::subject(SubjectKind::Database, "shop"),
            );
            cache.facts.cause = Some(FindingCause::PlanCache);
            let mut findings = vec![pressure, cache];
            Rule(Policy::Compiles).refine_fixture(&s, &mut findings);
            let carried: Vec<_> = findings[0].metrics.iter().map(|m| m.key.as_str()).collect();
            assert_eq!(carried, COMPILES);

            let table = support::subject(SubjectKind::Table, "public.orders");
            let mut stats = support::finding("stale-stats", "public.orders", Category::Maintenance, table.clone());
            stats.facts.cause = Some(FindingCause::TableStatistics);
            stats.metrics =
                vec![Metric::said(culprit_checks::stale_statistics::CHANGES_SINCE_UPDATE, 1234.0, Unit::Count)];
            let mut dead = support::finding("dead-rows", "public.orders", Category::Maintenance, table);
            dead.facts.cause = Some(FindingCause::DeadRows);
            let decided = decide(Policy::Statistics, &s.tables, &[], &[stats, dead], {
                let engine_id = s.server.engine.clone();
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
                let owner = roster.require(&engine_id).unwrap();
                owner.spec().dialect()
            });
            let roster = culprit_portable_roster::builtin_roster();
            let profile = roster.require(&s.server.engine).unwrap().spec();
            let Evidence::Statistics { changes: Some(1234.0), refresh: Some(refresh) } = &decided[0].evidence else {
                panic!("expected a targeted statistics refresh");
            };
            assert_eq!(
                refresh.render(culprit_model::AdviceDisclosure::Granted, profile.dialect(), profile.grammar()).unwrap(),
                "ANALYZE public.orders;"
            );
        });
    }

    #[test]
    fn fix_sql_appends_analyze_with_the_catalog_schema_and_table_as_identifiers() {
        let mut s: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap();
        s.tables.truncate(1);
        for (schema, name, target) in [
            ("shop", "orders", "shop.orders"),
            ("Sales", "Orders", r#""Sales"."Orders""#),
            ("shop", "order\"items", r#"shop."order""items""#),
            ("shop.eu", "orders.2025", r#""shop.eu"."orders.2025""#),
            ("shop", "orders; DROP TABLE users", r#"shop."orders; DROP TABLE users""#),
        ] {
            let table = &mut s.tables[0];
            table.schema = schema.into();
            table.name = name.into();
            table.rows = Some(100_000.0);
            table.modifications_since_analyze = Some(80_000.0);
            let mut findings = crate::analysis::checks::maintenance::stale_stats(&s);
            let [stats] = findings.as_slice() else { panic!("expected one stale table") };
            // A plugged-in cleanup check can recommend a vacuum without refreshing statistics.
            let mut cleanup = support::finding("cleanup", name, Category::Maintenance, stats.subject.clone());
            cleanup.facts.cause = Some(FindingCause::DeadRows);
            cleanup.fix = Some(culprit_model::Fix {
                summary: String::new(),
                sql: Some(culprit_model::SuggestedSql::user_statement(format!("VACUUM {target};"))),
                cost: None,
            });
            findings.push(cleanup);

            Rule(Policy::Statistics).refine_fixture(&s, &mut findings);
            let [cleanup] = findings.as_slice() else { panic!("expected statistics to be absorbed") };
            assert_eq!(repair(cleanup, &s), Some(format!("VACUUM {target};\nANALYZE {target};")));
        }
    }

    #[test]
    fn statistics_and_cleanup_need_the_same_unambiguous_table() {
        let mut s: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap();
        let mut t = s.tables[0].clone();
        t.schema = "shop.eu".into();
        t.name = "orders".into();
        let mut other = t.clone();
        other.schema = "shop".into();
        other.name = "eu.orders".into();
        s.tables = vec![t, other];
        let subject = support::subject(SubjectKind::Table, "shop.eu.orders");
        let mut stats = support::finding("custom-statistics", "orders", Category::Maintenance, subject.clone());
        stats.facts.cause = Some(FindingCause::TableStatistics);
        stats.facts.catalog_refs.push(CatalogObjectRef::Table { schema: "shop.eu".into(), table: "orders".into() });
        let mut cleanup = support::finding("cleanup", "orders", Category::Maintenance, subject);
        cleanup.facts.cause = Some(FindingCause::DeadRows);
        cleanup.fix = Some(culprit_model::Fix {
            summary: String::new(),
            sql: Some(culprit_model::SuggestedSql::user_statement("VACUUM;")),
            cost: None,
        });
        for references in [vec![], vec![CatalogObjectRef::Table { schema: "shop".into(), table: "eu.orders".into() }]] {
            cleanup.facts.catalog_refs = references;
            let mut findings = vec![stats.clone(), cleanup.clone()];
            assert!(Rule(Policy::Statistics).refine_fixture_traced(&s, &mut findings).is_empty());
            assert_eq!(findings.len(), 2);
            assert_eq!(repair(&findings[1], &s).as_deref(), Some("VACUUM;"));
        }
        cleanup.facts.catalog_refs.clone_from(&stats.facts.catalog_refs);
        let mut findings = vec![stats, cleanup];
        Rule(Policy::Statistics).refine_fixture(&s, &mut findings);
        assert_eq!(findings.len(), 1);
        assert_eq!(repair(&findings[0], &s).as_deref(), Some("VACUUM;\nANALYZE \"shop.eu\".orders;"));
    }

    #[test]
    fn absorbed_statistics_append_only_the_refresh_supported_by_the_dialect() {
        let mut s: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap();
        let table = support::subject(SubjectKind::Table, "public.orders");
        let mut stats = support::finding("custom-statistics", "orders", Category::Maintenance, table.clone());
        stats.facts.cause = Some(FindingCause::TableStatistics);
        let mut cleanup = support::finding("cleanup", "orders", Category::Maintenance, table);
        cleanup.facts.cause = Some(FindingCause::DeadRows);
        cleanup.fix = Some(culprit_model::Fix {
            summary: String::new(),
            sql: Some(culprit_model::SuggestedSql::user_statement("SELECT 1;")),
            cost: None,
        });
        for engine in culprit_portable_roster::builtin_roster().engines().map(|owner| owner.id()) {
            s.server.engine = engine.clone();
            let mut findings = vec![stats.clone(), cleanup.clone()];
            Rule(Policy::Statistics).refine_fixture(&s, &mut findings);
            let [cleanup] = findings.as_slice() else { panic!("expected statistics to be absorbed") };
            let expected = match engine.as_str() {
                "mssql" => "SELECT 1;\nUPDATE STATISTICS [public].[orders];",
                "mysql" => "SELECT 1;\nANALYZE TABLE `public`.`orders`;",
                "sqlite" => "SELECT 1;\nANALYZE \"public\".\"orders\";",
                "yugabyte" | "postgres" => "SELECT 1;\nANALYZE public.orders;",
                "clickhouse" => "SELECT 1;",
                _ => unreachable!("fixture requires a built-in engine"),
            };
            assert_eq!(repair(cleanup, &s).as_deref(), Some(expected), "{engine:?}");
        }
    }

    #[test]
    fn dead_rows_only_absorbs_base_stale_stats_and_not_correlated_or_scale_factor_subfindings() {
        let s: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap();
        let table = support::subject(SubjectKind::Table, "public.orders");
        let correlated = support::finding(
            "stale-stats",
            "correlated:public.orders(status,region)",
            Category::Maintenance,
            table.clone(),
        );
        let scale_factor =
            support::finding("dead-rows", "scale-factor:public.orders", Category::Maintenance, table.clone());
        let mut base_stats = support::finding("stale-stats", "public.orders", Category::Maintenance, table.clone());
        let mut base_dead = support::finding("dead-rows", "public.orders", Category::Maintenance, table);

        base_stats.facts.cause = Some(FindingCause::TableStatistics);
        base_dead.facts.cause = Some(FindingCause::DeadRows);
        base_stats.id = culprit_model::FindingId::parse("opaque:statistics").expect("valid fixture identifier");
        base_dead.id = culprit_model::FindingId::parse("opaque:cleanup").expect("valid fixture identifier");

        // Sub-findings (correlated stats, scale-factor tuning) are never absorbed into or by each other.
        assert!(
            decide(Policy::Statistics, &s.tables, &[], &[correlated.clone(), base_dead.clone()], {
                let engine_id = s.server.engine.clone();
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
                let owner = roster.require(&engine_id).unwrap();
                owner.spec().dialect()
            })
            .is_empty()
        );
        assert!(
            decide(Policy::Statistics, &s.tables, &[], &[base_stats.clone(), scale_factor], {
                let engine_id = s.server.engine.clone();
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
                let owner = roster.require(&engine_id).unwrap();
                owner.spec().dialect()
            })
            .is_empty()
        );

        // Base stale-stats is absorbed into base dead-rows while correlated stats stays independent.
        let mut findings = vec![correlated, base_stats, base_dead];
        Rule(Policy::Statistics).refine_fixture(&s, &mut findings);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().any(|f| f.id == "stale-stats:correlated:public.orders(status,region)"));
        assert!(findings.iter().any(|f| f.id == "opaque:cleanup"));
    }

    #[test]
    fn disabled_autovacuum_and_scale_factor_deduplicate_with_base_and_config_findings() {
        let mut s: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap();
        crate::analysis::postgres_settings_fixture::record_settings_acquisition(&mut s, true);
        // 1. A table with autovacuum_enabled=false and >= 20% dead rows emits one High `dead-rows:<table>` finding
        // (whose fix already sets `autovacuum_enabled = true`), not a duplicate `dead-rows:autovacuum-disabled:<table>`.
        let orders = s.tables.iter_mut().find(|t| t.name == "orders").unwrap();
        orders.rows = Some(100_000.0);
        orders.dead_rows = Some(50_000.0);
        orders.storage = Some(crate::TableStorage {
            base: culprit_model::catalog::TableStorage {
                options: vec!["autovacuum_enabled=false".into()],
                ..Default::default()
            },
            ..Default::default()
        });
        let findings = crate::analysis::checks::maintenance::dead_rows(&s);
        let base = findings.iter().find(|f| f.id == "dead-rows:public.orders").expect("base dead-rows finding");
        assert_eq!(base.severity, Severity::High);
        assert!(!findings.iter().any(|f| f.id == "dead-rows:autovacuum-disabled:public.orders"));

        // 2. A >= 10M-row table inheriting the server's autovacuum_vacuum_scale_factor = 0.2 with >= 1% churn is
        // covered by `config:autovacuum-scale`, so `dead-rows:scale-factor:<table>` does not duplicate it.
        let events = s.tables.iter_mut().find(|t| t.name == "events").unwrap();
        events.rows = Some(15_000_000.0);
        events.dead_rows = Some(200_000.0);
        events.updates = Some(500_000.0);
        let report = {
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(report.findings.iter().any(|f| f.id == "config:autovacuum-scale"));
        assert!(!report.findings.iter().any(|f| f.id == "dead-rows:scale-factor:public.events"));
    }

    #[test]
    fn statistics_refresh_uses_grammar_and_engine_capability_not_substring_matching() {
        let mut s: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap();
        s.tables.truncate(1);
        s.tables[0].schema = "shop".into();
        s.tables[0].name = "ANALYZE".into();
        let subject = support::subject(SubjectKind::Table, "shop.ANALYZE");
        let mut stats = support::finding("custom-statistics", "shop.ANALYZE", Category::Maintenance, subject.clone());
        stats.facts.cause = Some(FindingCause::TableStatistics);

        // Quoted table literally named "ANALYZE" still receives the statistics refresh statement.
        let mut plain_vacuum = support::finding("cleanup", "shop.ANALYZE", Category::Maintenance, subject.clone());
        plain_vacuum.facts.cause = Some(FindingCause::DeadRows);
        plain_vacuum.fix = Some(culprit_model::Fix {
            summary: String::new(),
            sql: Some(culprit_model::SuggestedSql::user_statement(r#"VACUUM shop."ANALYZE";"#)),
            cost: None,
        });
        let mut findings = vec![stats.clone(), plain_vacuum];
        Rule(Policy::Statistics).refine_fixture(&s, &mut findings);
        assert_eq!(repair(&findings[0], &s).as_deref(), Some("VACUUM shop.\"ANALYZE\";\nANALYZE shop.\"ANALYZE\";"));

        // `VACUUM (ANALYZE)` already refreshes statistics via Postgres's engine capability and is not duplicated.
        let mut vacuum_analyze = support::finding("cleanup", "shop.ANALYZE", Category::Maintenance, subject);
        vacuum_analyze.facts.cause = Some(FindingCause::DeadRows);
        vacuum_analyze.fix = Some(culprit_model::Fix {
            summary: String::new(),
            sql: Some(culprit_model::SuggestedSql::user_statement(r#"VACUUM (ANALYZE) shop."ANALYZE";"#)),
            cost: None,
        });
        let mut findings = vec![stats, vacuum_analyze];
        Rule(Policy::Statistics).refine_fixture(&s, &mut findings);
        assert_eq!(repair(&findings[0], &s).as_deref(), Some(r#"VACUUM (ANALYZE) shop."ANALYZE";"#));
    }
}
