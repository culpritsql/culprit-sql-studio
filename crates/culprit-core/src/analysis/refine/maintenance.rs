//! Resolve shared maintenance causes from typed source facts, then apply state and render their explanation.
#[cfg(test)]
use super::RefineFixture;
use super::{BTreeMap, BTreeSet, Finding, FindingCause, FindingRole, Severity, SubjectKind, format, key, support, t};
use crate::SnapshotDraft as Snapshot;
use crate::analysis::Refine;
use crate::{CatalogObjectRef, CleanupHolder, RefinementDecision, RefinementOutcome};

#[derive(Clone, Copy)]
pub(super) enum Policy {
    Compiles,
    Statistics,
    Slot,
}
impl Policy {
    fn id(self) -> &'static str {
        match self {
            Self::Compiles => "plan-cache-carries-compiles",
            Self::Statistics => "dead-rows-carry-statistics",
            Self::Slot => "slot-carries-cleanup",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Compiles => "the plan cache finding carries the compile load",
            Self::Statistics => "dead rows absorb the table's stale statistics",
            Self::Slot => "a replication slot's finding carries the cleanup it holds back",
        }
    }
}
pub(super) struct Rule(pub Policy);

/// The compile pressure metrics the plan cache finding carries: its compiles, not its recompiles.
const COMPILES: [&str; 2] =
    [key!("check.compile_pressure.metric.compiles"), key!("check.compile_pressure.metric.per_minute")];

#[derive(Clone, Debug, PartialEq)]
enum Evidence {
    Compiles,
    Statistics { changes: Option<f64>, target: String },
    Slot { transactions: f64, catalog_only: bool },
}
#[derive(Clone, Debug, PartialEq)]
struct Decision {
    from: usize,
    into: usize,
    evidence: Evidence,
}

/// Positive native retention proof for a finding's exact slot and horizon.
struct SlotHold {
    from: usize,
    name: String,
    transactions: f64,
    catalog_only: bool,
}

fn retention_proofs(snapshot: &Snapshot, findings: &[Finding]) -> Vec<SlotHold> {
    use crate::telemetry::CleanupHorizon::Catalog;
    let Some(retention) = snapshot.pressure.as_ref().and_then(|p| p.native.retention.as_ref()).filter(|r| r.is_valid())
    else {
        return Vec::new();
    };
    findings
        .iter()
        .enumerate()
        .filter(|(_, finding)| finding.facts.refine_role == Some(FindingRole::HeldCleanup))
        .filter_map(|(from, finding)| {
            let key = finding.facts.cleanup_retention_key.as_ref()?;
            let horizon = finding.facts.cleanup_horizon?;
            if !retention.is_horizon_complete(horizon) || retention.oldest_observed(horizon).len() != 1 {
                return None;
            }
            let holder = retention.holders.iter().find(|holder| {
                holder.holder == CleanupHolder::ReplicationSlot && holder.key().is_ok_and(|native| &native == key)
            })?;
            Some(SlotHold {
                from,
                name: holder.name.clone(),
                transactions: holder.transactions_behind(horizon).filter(|age| *age > 0)? as f64,
                catalog_only: horizon == Catalog,
            })
        })
        .collect()
}

fn decide(
    policy: Policy,
    tables: &[crate::TableStat],
    slots: &[SlotHold],
    findings: &[Finding],
    dialect: &dyn crate::dialect::Dialect,
) -> Vec<Decision> {
    let mut out = Vec::new();
    match policy {
        Policy::Compiles => {
            if let (Some(from), Some(into)) = (
                findings.iter().position(|f| f.facts.refine_role == Some(FindingRole::CompilePressure)),
                findings.iter().position(|f| f.facts.cause == Some(FindingCause::PlanCache)),
            ) {
                out.push(Decision { from, into, evidence: Evidence::Compiles });
            }
        }
        Policy::Statistics => {
            let mut cleanup_by_table = BTreeMap::new();
            for (index, cleanup) in
                findings.iter().enumerate().filter(|(_, f)| f.facts.cause == Some(FindingCause::DeadRows))
            {
                if let Some(table) = table_identity(tables, cleanup) {
                    cleanup_by_table.entry(table).or_insert(index);
                }
            }
            for (from, f) in
                findings.iter().enumerate().filter(|(_, f)| f.facts.cause == Some(FindingCause::TableStatistics))
            {
                let Some(table) = table_identity(tables, f) else { continue };
                if let Some(&into) = cleanup_by_table.get(&table) {
                    let changes = f
                        .metrics
                        .iter()
                        .find(|m| m.is(crate::analysis::checks::maintenance::CHANGES_SINCE_UPDATE))
                        .map(|m| m.value);
                    let target = support::qualified_in(dialect, table.0, table.1);
                    out.push(Decision { from, into, evidence: Evidence::Statistics { changes, target } });
                }
            }
        }
        Policy::Slot => {
            for holder in slots {
                if let Some(into) = findings
                    .iter()
                    .position(|f| f.facts.refine_role == Some(FindingRole::ReplicaLag) && f.subject.name == holder.name)
                {
                    out.push(Decision {
                        from: holder.from,
                        into,
                        evidence: Evidence::Slot {
                            transactions: holder.transactions,
                            catalog_only: holder.catalog_only,
                        },
                    });
                }
            }
        }
    }
    out
}

/// A table subject selects the one distinct typed owner whose qualified name agrees exactly.
/// Only a finding without table-owning references can resolve its subject from the snapshot catalog.
fn table_identity<'a>(tables: &'a [crate::TableStat], finding: &'a Finding) -> Option<(&'a str, &'a str)> {
    if finding.subject.kind != SubjectKind::Table {
        return None;
    }
    let mut owners = finding
        .facts
        .catalog_refs
        .iter()
        .filter_map(|reference| match reference {
            CatalogObjectRef::Table { schema, table }
            | CatalogObjectRef::Index { schema, table, .. }
            | CatalogObjectRef::Column { schema, table, .. }
            | CatalogObjectRef::ForeignKey { schema, table, .. }
            | CatalogObjectRef::Constraint { schema, table, .. }
            | CatalogObjectRef::Statistics { schema, table, .. } => Some((schema.as_str(), table.as_str())),
            CatalogObjectRef::Sequence { .. } => None,
        })
        .peekable();
    if owners.peek().is_some() {
        return unique_subject_table(&finding.subject.name, owners);
    }
    let tables = tables.iter().map(|t| (t.schema.as_str(), t.name.as_str()));
    unique_subject_table(&finding.subject.name, tables)
}

fn unique_subject_table<'a>(
    name: &str,
    tables: impl Iterator<Item = (&'a str, &'a str)>,
) -> Option<(&'a str, &'a str)> {
    let mut matches = tables.filter(|(schema, table)| format!("{schema}.{table}") == name);
    let first = matches.next()?;
    matches.all(|table| table == first).then_some(first)
}

impl Refine for Rule {
    fn name(&self) -> &str {
        self.0.label()
    }
    fn refine_traced_in(
        &self,
        s: &Snapshot,
        findings: &mut Vec<Finding>,
        engine: crate::EngineAccess,
        _engines: crate::CheckEngines<'_>,
    ) -> Vec<RefinementDecision> {
        self.apply(s, findings, engine.profile().dialect())
    }
}

impl Rule {
    fn apply(
        &self,
        s: &Snapshot,
        findings: &mut Vec<Finding>,
        dialect: &dyn crate::dialect::Dialect,
    ) -> Vec<RefinementDecision> {
        let slots = if matches!(self.0, Policy::Slot) { retention_proofs(s, findings) } else { Vec::new() };
        let decisions = decide(self.0, &s.tables, &slots, findings, dialect);
        let sources: Vec<_> = decisions.iter().map(|d| findings[d.from].clone()).collect();
        let trace = decisions
            .iter()
            .map(|d| RefinementDecision {
                rule: self.0.id().into(),
                finding: Some(findings[d.from].id.to_string()),
                outcome: RefinementOutcome::Absorbed { into: findings[d.into].id.to_string() },
                queries: findings[d.from].queries.iter().map(|r| r.id.clone()).collect(),
                tables: if findings[d.from].subject.kind == SubjectKind::Table {
                    vec![findings[d.from].subject.name.clone()]
                } else {
                    Vec::new()
                },
            })
            .collect();
        for (d, source) in decisions.iter().zip(&sources) {
            let f = &mut findings[d.into];
            f.severity = f.severity.max(source.severity);
            f.impact.score = f.impact.score.max(source.impact.score);
            match d.evidence {
                Evidence::Compiles => {
                    f.metrics.extend(source.metrics.iter().filter(|m| COMPILES.iter().any(|k| m.is(k))).cloned())
                }
                Evidence::Slot { .. } => f
                    .metrics
                    .extend(source.metrics.iter().filter(|m| m.is(key!("check.held_cleanup.metric.behind"))).cloned()),
                Evidence::Statistics { ref target, .. } => {
                    if let Some(sql) = f.fix.as_mut().and_then(|fix| fix.sql.as_mut())
                        && !sql.contains("ANALYZE")
                        && let Some(refresh) = dialect.refresh_statistics(target)
                    {
                        sql.push('\n');
                        sql.push_str(&refresh);
                    }
                }
            }
        }
        for (d, source) in decisions.iter().zip(&sources) {
            let f = &mut findings[d.into];
            f.summary.push(' ');
            match d.evidence {
                Evidence::Compiles => {
                    f.summary.push_str(&t!("refine.maintenance.compiles", title = source.title.trim_end_matches('.')));
                    f.verify.extend(source.verify.iter().cloned());
                    f.facts.advice.running_totals_explained |= source.facts.advice.running_totals_explained;
                }
                Evidence::Statistics { changes, .. } => f.summary.push_str(&match changes {
                    Some(c) => t!("refine.maintenance.statistics_changes", changes = format::count(c)),
                    None => t!("refine.maintenance.statistics"),
                }),
                Evidence::Slot { transactions, catalog_only } => {
                    let transactions = format::count(transactions);
                    f.summary.push_str(&if catalog_only {
                        t!("refine.maintenance.slot_catalog", transactions = transactions)
                    } else {
                        t!("refine.maintenance.slot_vacuum", transactions = transactions)
                    });
                }
            }
        }
        let gone: BTreeSet<_> = decisions.iter().map(|d| d.from).collect();
        let mut at = 0;
        findings.retain(|_| {
            let keep = !gone.contains(&at);
            at += 1;
            keep
        });
        trace
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BTreeMap, BTreeSet, COMPILES, CatalogObjectRef, CleanupHolder, Decision, Evidence, Finding, FindingCause,
        FindingRole, Policy, Refine, RefineFixture, RefinementDecision, RefinementOutcome, Rule, Severity, SlotHold,
        SubjectKind, decide, format, key, retention_proofs, support, t, table_identity, unique_subject_table,
    };
    use crate::OpenTransaction;
    use crate::SnapshotDraft as Snapshot;
    use culprit_model::finding::Category;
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
            f.facts.cleanup_horizon = Some(crate::telemetry::CleanupHorizon::Data);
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
        s.pressure.as_mut().unwrap().native.retention.as_mut().unwrap().holders[0].horizons[0].protects =
            vec![crate::telemetry::CleanupHorizon::Catalog, crate::telemetry::CleanupHorizon::SharedCatalog];
        findings[0].facts.cleanup_horizon = Some(crate::telemetry::CleanupHorizon::Catalog);
        Rule(Policy::Slot).refine_fixture(&s, &mut findings);
        assert!(findings[0].summary.contains("system-catalog cleanup"));
        assert!(!findings[0].summary.contains("any table, in any database"));
        assert!(findings[0].summary.contains("does not establish"));
    }

    #[test]
    fn partial_retention_or_tied_observations_cannot_be_folded_into_an_exclusive_cause() {
        let (mut snapshot, findings) = slot();
        snapshot.pressure.as_mut().unwrap().native.retention.as_mut().unwrap().sources[0].state =
            crate::SourceState::Partial;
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
            crate::SourceState::Collected;
        let mut tied = snapshot.pressure.as_ref().unwrap().native.retention.as_ref().unwrap().holders[0].clone();
        tied.identity = crate::telemetry::NativeIdentity::new("another-slot");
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
        crate::i18n::scope("fr", || {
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
                vec![Metric::said(crate::analysis::checks::maintenance::CHANGES_SINCE_UPDATE, 1234.0, Unit::Count)];
            let mut dead = support::finding("dead-rows", "public.orders", Category::Maintenance, table);
            dead.facts.cause = Some(FindingCause::DeadRows);
            let decided = decide(Policy::Statistics, &s.tables, &[], &[stats, dead], {
                let engine_id = s.server.engine.clone();
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
                let owner = roster.require(&engine_id).unwrap();
                owner.spec().dialect()
            });
            assert_eq!(
                decided[0].evidence,
                Evidence::Statistics { changes: Some(1234.0), target: "public.orders".into() }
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
            cleanup.fix =
                Some(crate::Fix { summary: String::new(), sql: Some(format!("VACUUM {target};")), cost: None });
            findings.push(cleanup);

            Rule(Policy::Statistics).refine_fixture(&s, &mut findings);
            let [cleanup] = findings.as_slice() else { panic!("expected statistics to be absorbed") };
            assert_eq!(cleanup.fix.as_ref().unwrap().sql, Some(format!("VACUUM {target};\nANALYZE {target};")));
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
        cleanup.fix = Some(crate::Fix { summary: String::new(), sql: Some("VACUUM;".into()), cost: None });
        for references in [vec![], vec![CatalogObjectRef::Table { schema: "shop".into(), table: "eu.orders".into() }]] {
            cleanup.facts.catalog_refs = references;
            let mut findings = vec![stats.clone(), cleanup.clone()];
            assert!(Rule(Policy::Statistics).refine_fixture_traced(&s, &mut findings).is_empty());
            assert_eq!(findings.len(), 2);
            assert_eq!(findings[1].fix.as_ref().unwrap().sql.as_deref(), Some("VACUUM;"));
        }
        cleanup.facts.catalog_refs.clone_from(&stats.facts.catalog_refs);
        let mut findings = vec![stats, cleanup];
        Rule(Policy::Statistics).refine_fixture(&s, &mut findings);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].fix.as_ref().unwrap().sql.as_deref(), Some("VACUUM;\nANALYZE \"shop.eu\".orders;"));
    }

    #[test]
    fn absorbed_statistics_append_only_the_refresh_supported_by_the_dialect() {
        let mut s: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap();
        let table = support::subject(SubjectKind::Table, "public.orders");
        let mut stats = support::finding("custom-statistics", "orders", Category::Maintenance, table.clone());
        stats.facts.cause = Some(FindingCause::TableStatistics);
        let mut cleanup = support::finding("cleanup", "orders", Category::Maintenance, table);
        cleanup.facts.cause = Some(FindingCause::DeadRows);
        cleanup.fix = Some(crate::Fix { summary: String::new(), sql: Some("SELECT 1;".into()), cost: None });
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
            assert_eq!(cleanup.fix.as_ref().unwrap().sql.as_deref(), Some(expected), "{engine:?}");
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
        orders.storage =
            Some(crate::TableStorage { options: vec!["autovacuum_enabled=false".into()], ..Default::default() });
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
}
