//! Supply admitted relation, plan, and counter evidence to the portable foreign-key rule.
use super::{Capability, Category, CheckInfo, Finding, Snapshot, diagnosis};
use crate::analysis::evidence::Requirement as Evidence;
use culprit_checks::indexes::foreign_keys as portable;
#[cfg(test)]
use culprit_model::EngineId;
use culprit_model::catalog::ForeignKey;
use culprit_model::t;

const ID: &str = "unindexed-fk";

fn declared_id() -> culprit_model::CheckId {
    culprit_model::CheckId::parse(ID).expect("declared check ID")
}

pub fn unindexed_fk_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let crate::CheckEngines::Admitted(roster) = engines;
    let declaration = portable::declaration(declared_id());
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        category: Category::Indexes,
        title: t!("check.unindexed_fk.info.title"),
        description: t!("check.unindexed_fk.info.description"),
        engines: roster.engines().filter(|owner| declaration.applies(*owner)).map(|owner| owner.id()).collect(),
        requires: vec![Capability::TableStats],
    }
}

check!(
    UnindexedFkCheck: unindexed_fk_info,
    kit = run,
    evidence = &[Evidence::IndexCatalog, Evidence::ForeignKeys],
);

fn run(
    source: crate::ResolvedSnapshot<'_>,
    scan: &culprit_check_kit::Scan<'_>,
) -> culprit_model::error::Result<Vec<Finding>> {
    let check = bind_foreign_keys(source, diagnosis::admitted_catalog(source, scan)?);
    Ok(culprit_checks::analyze(scan, source.roster(), &[&check])?.into_iter().map(Finding::from).collect())
}

pub(crate) fn bind_foreign_keys<'a>(
    source: crate::ResolvedSnapshot<'a>,
    catalog: culprit_checks::indexes::AdmittedCatalog<'a>,
) -> portable::ForeignKeyCheck<'a, impl portable::Measurements> {
    portable::ForeignKeyCheck::bind(
        catalog,
        foreign_key_measurements(source, source.plans()),
        declared_id(),
        source.policies(),
    )
}

pub(crate) fn foreign_key_measurements<'a>(
    source: crate::ResolvedSnapshot<'a>,
    plans: culprit_model::engine_access::CheckPlans<'a>,
) -> impl portable::Measurements {
    ForeignKeys { snapshot: source.wire(), access: source.access(), plans }
}

struct ForeignKeys<'a> {
    snapshot: &'a Snapshot,
    access: culprit_model::engine_access::EngineAccess,
    plans: culprit_model::engine_access::CheckPlans<'a>,
}

impl portable::Measurements for ForeignKeys<'_> {
    fn catalog_for_key(&self, key: &ForeignKey) -> bool {
        crate::analysis::evidence::index_catalog_for_table_in(self.snapshot, &key.schema, &key.table, self.access)
            .is_none()
    }
    fn touching(&self, key: &ForeignKey) -> Vec<portable::KeyRead> {
        through_foreign_key_in(self.snapshot, key, self.access, self.plans)
    }
}

pub(crate) fn unindexed_fk_finding_id(key: &ForeignKey) -> Option<culprit_model::FindingId> {
    portable::unindexed_fk_finding_id(&declared_id(), key)
}

/// The unindexed-fk findings of `snapshot`: its cases, each worded.
#[cfg(test)]
pub(crate) fn unindexed_fk(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &crate::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        super::diagnosis::run_registered(
            ID,
            snapshot,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            crate::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

pub(crate) fn fk_is_indexed(snapshot: &Snapshot, fk: &ForeignKey) -> bool {
    snapshot.indexes_on(&fk.schema, &fk.table).any(|index| diagnosis::search_index(index).serves_foreign_key(fk))
}

/// Keep text-only references to show a relation in use. When a plan is present,
/// retain the statement only if its read is one this index would serve.
fn through_foreign_key_in(
    snapshot: &Snapshot,
    fk: &ForeignKey,
    access: culprit_model::engine_access::EngineAccess,
    plans: culprit_model::engine_access::CheckPlans<'_>,
) -> Vec<portable::KeyRead> {
    let target = crate::analysis::support::table_target(snapshot, &fk.schema, &fk.table);
    let statements = snapshot.queries().iter().enumerate().map(|(position, query)| {
        let plan = crate::analysis::support::check_query_plan(query, Some(plans));
        (position, query.text.as_str(), plan)
    });
    portable::key_reads(
        fk,
        &target,
        access.grammar(),
        statements,
        snapshot.indexes_on(&fk.schema, &fk.table).map(|row| &row.base),
    )
}

#[cfg(test)]
mod admitted_policy_tests {
    use super::{EngineId, Snapshot, portable, through_foreign_key_in, unindexed_fk, unindexed_fk_finding_id};
    use culprit_model::engine_access::EngineAccess;

    fn access(engine: EngineId) -> EngineAccess {
        EngineAccess::admitted(culprit_portable_roster::builtin_roster().require(&engine).unwrap())
    }

    #[test]
    fn foreign_key_lookup_uses_the_first_partial_witness_until_a_complete_lookup_is_present() {
        use culprit_model::finding::CatalogObjectRef;

        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../../fixtures/postgres-demo.json")).unwrap();
        let mut key = snapshot.foreign_keys[0].clone();
        key.columns = vec!["tenant_id".into(), "order_id".into()];
        snapshot.foreign_keys = vec![key.clone()];
        snapshot.tables.iter_mut().find(|table| table.schema == key.schema && table.name == key.table).unwrap().rows =
            Some(2_000_000.0);
        let mut first = snapshot.indexes[0].clone();
        first.name = "active_orders".into();
        first.schema.clone_from(&key.schema);
        first.table.clone_from(&key.table);
        first.columns = vec!["ORDER_ID DESC".into(), "tenant_id".into(), "state".into()];
        first.filter = Some("state = 1".into());
        first.filter_facts = None;
        first.is_disabled = false;
        let mut second = first.clone();
        second.name = "pending_orders".into();
        second.filter = Some("state = 2".into());
        let mut full = first.clone();
        full.name = "all_orders".into();
        full.filter = Some("tenant_id IS NOT NULL AND order_id IS NOT NULL".into());
        let mut elsewhere = full.clone();
        elsewhere.schema.push_str("_other");
        full.is_disabled = true;
        snapshot.indexes = vec![elsewhere, first, second, full];
        let id = unindexed_fk_finding_id(&key).unwrap();
        let missing = |snapshot: &Snapshot| unindexed_fk(snapshot).into_iter().find(|finding| finding.id == id);
        let finding = missing(&snapshot).expect("neither filtered nor disabled indexes cover every child");
        let witnesses: Vec<_> = finding
            .facts
            .catalog_refs
            .iter()
            .filter_map(|reference| match reference {
                CatalogObjectRef::Index { index, .. } => Some(index.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(witnesses, ["active_orders"]);
        snapshot.indexes.last_mut().unwrap().is_disabled = false;
        assert!(missing(&snapshot).is_none());
    }

    #[test]
    fn engine_specific_verification_requires_a_registered_foreign_key_policy() {
        let policies = crate::engines::builtin_analysis_policies();
        let roster = culprit_portable_roster::builtin_roster();
        for engine in roster.engines() {
            let words = policies.foreign_key_words(engine);
            let per_connection = engine.id() == culprit_portable_roster::engine_ids::SQLITE;
            assert_eq!(words.explain.is_some(), per_connection);
            assert_eq!(words.opt_in.is_some(), engine.spec().foreign_keys_opt_in_per_connection());
            assert_eq!(words.pattern_opt_in.is_some(), words.opt_in.is_some());
            assert_eq!(
                words.concurrent_create.is_some(),
                engine.spec().online_index_ddl() == culprit_model::OnlineIndexDdlKind::Concurrently
            );
            let unregistered = culprit_check_kit::engine_policy::AnalysisPolicies::default().foreign_key_words(engine);
            assert!(unregistered.explain.is_none());
            assert!(unregistered.opt_in.is_none() && unregistered.pattern_opt_in.is_none());
            assert!(unregistered.concurrent_create.is_none());
        }
    }

    #[test]
    fn foreign_key_roles_and_native_notes_follow_the_admitted_engine() {
        for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::SQLITE] {
            let is_file = engine == culprit_portable_roster::engine_ids::SQLITE;
            let fixture = if is_file {
                include_str!("../../../../../../fixtures/sqlite-demo.json")
            } else {
                include_str!("../../../../../../fixtures/postgres-demo.json")
            };
            let mut snapshot: Snapshot = serde_json::from_str(fixture).unwrap();
            let mut key = snapshot.foreign_keys[0].clone();
            key.columns = vec!["synthetic_child_key".into()];
            snapshot.foreign_keys = vec![key.clone()];
            snapshot
                .tables
                .iter_mut()
                .find(|table| table.schema == key.schema && table.name == key.table)
                .unwrap()
                .rows = Some(2_000_000.0);
            let finding = culprit_model::i18n::scope("en", || unindexed_fk(&snapshot))
                .into_iter()
                .find(|finding| Some(&finding.id) == unindexed_fk_finding_id(&key).as_ref())
                .expect("an observed large child with no index needs its own finding");
            assert_eq!(finding.facts.index_advice, Some(culprit_model::finding::IndexAdviceRole::Add));
            let file_words = crate::engines::builtin_analysis_policies()
                .foreign_key_words(access(culprit_portable_roster::engine_ids::SQLITE).resolved());
            let note = culprit_model::i18n::scope("en", file_words.opt_in.unwrap());
            assert_eq!(finding.caveats.contains(&note), is_file);
        }
    }

    #[test]
    fn a_local_plan_step_cannot_authorize_another_relations_automatic_index_for_a_foreign_key() {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../../fixtures/sqlite-demo.json")).unwrap();
        let fk = snapshot
            .foreign_keys
            .iter()
            .find(|fk| fk.table == "orders" && fk.columns == ["customer_id"])
            .unwrap()
            .clone();
        let query = snapshot.queries().iter().find(|q| q.text.contains("LEFT OUTER JOIN")).unwrap().clone();
        let plan = query.plan.as_ref().unwrap();
        assert!(
            plan.nodes().iter().any(|node| node
                .names
                .relation
                .as_ref()
                .is_some_and(|r| r.relation.as_str() == "orders")
                && node.facts.automatic_index.is_none())
        );
        let roster = culprit_portable_roster::builtin_roster();
        let plans = crate::CheckEngines::Admitted(&roster).plans();
        let engine = access(culprit_portable_roster::engine_ids::SQLITE);
        for (database, schema, expected) in
            [(None, Some("main"), 1), (Some("warehouse"), Some("main"), 0), (None, Some("archive"), 0), (None, None, 0)]
        {
            let mut observed = query.clone();
            crate::analysis::plan_fixture::edit(observed.plan.as_mut().unwrap(), |plan| {
                let step = plan.root.children.iter_mut().find(|n| n.facts.automatic_index.is_some()).unwrap();
                step.names.relation = schema.map(|name| culprit_model::PlanRelationName {
                    catalog: database.map(|value| culprit_model::SqlIdent::new(value).unwrap()),
                    schema: Some(culprit_model::SqlIdent::new(name).unwrap()),
                    relation: culprit_model::SqlIdent::new("orders").unwrap(),
                });
            });
            snapshot.workload.as_mut().unwrap().queries = vec![observed];
            assert_eq!(
                through_foreign_key_in(&snapshot, &fk, engine, plans).len(),
                expected,
                "{database:?} {schema:?}"
            );
        }
    }

    #[test]
    fn catalog_reads_are_not_foreign_key_work_for_their_monitoring_owner() {
        let roster = culprit_portable_roster::builtin_roster();
        let plans = crate::CheckEngines::Admitted(&roster).plans();
        for (engine, application) in
            [(culprit_portable_roster::engine_ids::POSTGRES, true), (culprit_portable_roster::engine_ids::MSSQL, false)]
        {
            let owner = access(engine.clone());
            let mut snapshot = crate::analysis::waits::snapshot_with(engine);
            let mut key = snapshot.foreign_keys[0].clone();
            key.schema = "sys".into();
            key.table = "objects".into();
            key.columns = vec!["object_id".into()];
            let mut query = snapshot.queries()[0].clone();
            query.text = "SELECT * FROM sys.objects WHERE object_id = 42".into();
            query.plan = None;
            assert_eq!(!owner.profile().is_monitoring_text(&query.text), application);
            snapshot.workload.as_mut().unwrap().queries = vec![query];
            let reads = through_foreign_key_in(&snapshot, &key, owner, plans);
            assert_eq!(!reads.is_empty(), application);
        }
    }

    #[test]
    fn large_key_query_lookup_uses_the_admitted_grammar() {
        let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        let fk = snapshot
            .foreign_keys
            .iter()
            .find(|key| key.schema == "shop" && key.table == "orders" && key.columns == ["customer_id"])
            .expect("the SQL Server fixture owns this key")
            .clone();
        let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
        query.text = "SELECT * FROM [orders] WHERE customer_id = 1".into();
        query.plan = None;
        let mut unrelated = query.clone();
        unrelated.id = "not-a-key-read".into();
        unrelated.text = "SELECT 1".into();
        let queries = &mut snapshot.workload.as_mut().unwrap().queries;
        queries.truncate(1);
        queries.insert(0, unrelated);
        let roster = culprit_portable_roster::builtin_roster();
        let plans = crate::CheckEngines::Admitted(&roster).plans();
        let keyed = through_foreign_key_in(&snapshot, &fk, access(culprit_portable_roster::engine_ids::MSSQL), plans);
        assert_eq!(keyed.len(), 1);
        assert_eq!(keyed[0].position, 1);
        assert!(!keyed[0].plan_reads_child, "text alone cannot establish time lost to the missing index");
        assert!(
            through_foreign_key_in(&snapshot, &fk, access(culprit_portable_roster::engine_ids::CLICKHOUSE), plans)
                .is_empty()
        );
        let mssql = access(culprit_portable_roster::engine_ids::MSSQL);
        let mut foreign = fk.clone();
        foreign.schema = "public".into();
        assert!(through_foreign_key_in(&snapshot, &foreign, mssql, plans).is_empty());
        snapshot.workload.as_mut().unwrap().queries[1].text = "SELECT * FROM “orders” WHERE customer_id = 1".into();
        assert!(through_foreign_key_in(&snapshot, &fk, mssql, plans).is_empty());
        assert!(through_foreign_key_in(&snapshot, &foreign, mssql, plans).is_empty());
    }

    #[test]
    fn localized_verification_names_only_the_admitted_engines_search_step() {
        use culprit_model::i18n;
        use culprit_portable_roster::engine_ids::{POSTGRES, SQLITE};

        let mut sample = crate::analysis::waits::snapshot_with(POSTGRES);
        let key = sample.foreign_keys.remove(0);
        let between_scans = crate::analysis::checks::indexes::wording::between_scans(&sample);
        let policies = crate::engines::builtin_analysis_policies();
        let verify = |engine, count| {
            portable::fk_verify(
                &between_scans,
                &key,
                Some("Q-1"),
                count,
                "child_lookup",
                policies.foreign_key_words(access(engine).resolved()),
            )
        };

        for language in i18n::languages() {
            i18n::scope(&language.code, || {
                for count in [1, 2] {
                    let generic = verify(POSTGRES, count);
                    let search = verify(SQLITE, count);
                    assert!(generic[0].contains("child_lookup"));
                    assert!(search[0].contains("SEARCH … USING INDEX child_lookup"));
                    assert_eq!(
                        search[0].replace(" (`SEARCH … USING INDEX child_lookup`)", ""),
                        generic[0],
                        "{}",
                        language.code
                    );
                    assert_eq!(search[1..], generic[1..]);
                }
            });
        }
    }

    #[test]
    fn large_key_verification_uses_the_admitted_index_name_and_explain_style() {
        let snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
        let mut fk =
            crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES).foreign_keys.remove(0);
        fk.table = "Orders".into();
        fk.columns = vec!["CustomerId".into()];
        let slowed = [&snapshot.queries()[0]];
        let (mssql, sqlite) = culprit_model::i18n::scope("en", || {
            (
                portable::fk_verify(
                    &crate::analysis::checks::indexes::wording::between_scans(&snapshot),
                    &fk,
                    slowed.first().map(|query| query.id.as_str()),
                    slowed.len(),
                    &portable::generated_index_name(&fk, access(culprit_portable_roster::engine_ids::MSSQL).profile()),
                    crate::engines::builtin_analysis_policies()
                        .foreign_key_words(access(culprit_portable_roster::engine_ids::MSSQL).resolved()),
                ),
                portable::fk_verify(
                    &crate::analysis::checks::indexes::wording::between_scans(&snapshot),
                    &fk,
                    slowed.first().map(|query| query.id.as_str()),
                    slowed.len(),
                    &portable::generated_index_name(&fk, access(culprit_portable_roster::engine_ids::SQLITE).profile()),
                    crate::engines::builtin_analysis_policies()
                        .foreign_key_words(access(culprit_portable_roster::engine_ids::SQLITE).resolved()),
                ),
            )
        });
        assert!(mssql[0].contains("IX_Orders_CustomerId"), "{}", mssql[0]);
        assert!(!mssql[0].contains("USING INDEX"));
        assert!(sqlite[0].contains("USING INDEX ix_orders_customerid"), "{}", sqlite[0]);
    }
}
