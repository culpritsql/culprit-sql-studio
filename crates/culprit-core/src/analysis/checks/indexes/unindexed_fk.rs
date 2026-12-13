//! Supply admitted relation, plan, and counter evidence to the portable foreign-key rule.
use super::{
    Capability, Category, CheckInfo, Finding, IndexStat, IndexWriteCost, NewIndexAdvice, QueryStat, Snapshot,
    check_query_plan, counter_days, counter_days_for_rate, counters_measure_a_day_in, index_write_cost, query_impact,
    severity_for_impact, since_phrase_in, watched_long_enough_in,
};
use crate::analysis::evidence::Requirement as Evidence;
use crate::analysis::plan_presentation::PlanInput;
use culprit_checks::indexes::foreign_keys as portable;
use culprit_checks::indexes::scan_heavy::QueryImpact as PortableImpact;
#[cfg(test)]
use culprit_model::EngineId;
use culprit_model::catalog::ForeignKey;
use culprit_model::catalog::IndexStat as PortableIndex;
use culprit_model::t;
use culprit_model::workload::QueryStat as PortableQuery;

pub(crate) use portable::FK_OWN_FINDING_ROWS;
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
    let check = bind_foreign_keys(source, scan.base())?;
    Ok(culprit_checks::analyze(scan, source.roster(), &[&check])?.into_iter().map(Finding::from).collect())
}

pub(crate) fn bind_foreign_keys<'a>(
    source: crate::ResolvedSnapshot<'a>,
    base: &'a culprit_model::SnapshotBase,
) -> culprit_model::error::Result<portable::ForeignKeyCheck<'a, impl portable::Measurements<'a>>> {
    let snapshot = source.wire();
    let access = culprit_model::engine_access::EngineAccess::admitted(source.engine());
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    let days = counter_days(snapshot);
    let counters = portable::CounterEvidence {
        period: crate::analysis::support::counter_period_in(snapshot, access),
        days,
        rate_days: counter_days_for_rate(snapshot),
        say_per_day: days.is_some_and(|days| counters_measure_a_day_in(snapshot, days, access.profile())),
        watched_a_week: watched_long_enough_in(snapshot, access.profile()),
    };
    let origin = culprit_model::SectionProvenance {
        engine: source.engine().id(),
        scan_id: Some(snapshot.id.clone()),
        database: snapshot.identity.clone(),
        taken_at: culprit_model::UtcInstant::parse(&snapshot.taken_at)?,
    };
    Ok(portable::ForeignKeyCheck::bind(
        base,
        culprit_check_kit::Contributed::new(origin, counters),
        ForeignKeys { snapshot, access, plans, base },
        declared_id(),
        foreign_key_words(access.profile()),
    ))
}

fn foreign_key_words(profile: &culprit_model::Profile) -> portable::ForeignKeyWords {
    use culprit_sqlite_knowledge::foreign_key_words as sqlite;
    portable::ForeignKeyWords {
        explain: if profile.plan_omits_filter_predicates() { sqlite::explain } else { explain },
        opt_in: sqlite::key_opt_in,
        pattern_opt_in: sqlite::keys_opt_in,
        concurrent_create: culprit_postgres_knowledge::family::foreign_key_words::concurrent_create,
    }
}

fn explain(n: usize, query: &str, child: &str, index: &str) -> String {
    t!("check.unindexed_fk.verify.explain", n = n, query = query, child = child, index = index, sqlite = "no")
}

struct ForeignKeys<'a> {
    snapshot: &'a Snapshot,
    access: culprit_model::engine_access::EngineAccess,
    plans: culprit_model::engine_access::CheckPlans<'a>,
    base: &'a culprit_model::SnapshotBase,
}

impl<'a> ForeignKeys<'a> {
    fn native_query(&self, query: &PortableQuery) -> Option<&'a QueryStat> {
        let position = self.base.queries().iter().position(|row| std::ptr::eq(row, query))?;
        self.snapshot.queries().get(position)
    }
}

impl<'a> portable::Measurements<'a> for ForeignKeys<'a> {
    fn catalog_available(&self) -> bool {
        crate::analysis::evidence::index_catalog_in(self.snapshot, self.access).is_none()
    }
    fn indexed(&self, key: &ForeignKey) -> bool {
        fk_is_indexed(self.snapshot, key)
    }
    fn catalog_for_key(&self, key: &ForeignKey) -> bool {
        crate::analysis::evidence::index_catalog_for_table_in(self.snapshot, &key.schema, &key.table, self.access)
            .is_none()
    }
    fn enforced(&self, key: &ForeignKey) -> bool {
        fk_is_enforced(self.snapshot, key)
    }
    fn filtered_index(&self, key: &ForeignKey) -> Option<&'a PortableIndex> {
        let native = filtered_fk_index(self.snapshot, key)?;
        let position = self.snapshot.indexes.iter().position(|row| std::ptr::eq(row, native))?;
        self.base.fields().indexes.get(position)
    }
    fn touching(&self, key: &ForeignKey) -> Vec<&'a PortableQuery> {
        through_foreign_key_in(self.snapshot, key, self.access, self.plans)
            .into_iter()
            .filter_map(|query| {
                let position = self.snapshot.queries().iter().position(|row| std::ptr::eq(row, query))?;
                self.base.queries().get(position)
            })
            .collect()
    }
    fn history(&self, query: &PortableQuery) -> bool {
        self.native_query(query).is_some_and(|query| crate::analysis::query_is_history(self.snapshot, query))
    }
    fn plan_reads_child(&self, query: &PortableQuery, key: &ForeignKey) -> bool {
        self.native_query(query)
            .is_some_and(|query| plan_reads_whole_in(self.snapshot, query, &key.table, &key.columns, self.plans))
    }
    fn impact(&self, queries: &[&PortableQuery]) -> Option<PortableImpact> {
        let queries = queries.iter().map(|query| self.native_query(query)).collect::<Option<Vec<_>>>()?;
        let impact = query_impact(self.snapshot, &queries)?;
        Some(PortableImpact {
            share: impact.share,
            per_day_ms: impact.per_day_ms,
            severity: severity_for_impact(self.snapshot, &queries, &impact),
        })
    }
    fn create_sql(&self, key: &ForeignKey) -> Option<culprit_model::AdviceSql> {
        NewIndexAdvice::for_catalog(self.snapshot, self.access, &key.schema, &key.table, false).sql(
            None,
            &key.columns,
            &[],
        )
    }
    fn write_cost(&self, key: &ForeignKey) -> Option<IndexWriteCost> {
        index_write_cost(self.snapshot, self.access, &key.schema, &key.table)
    }
    fn index_name(&self, key: &ForeignKey) -> String {
        generated_index_name(key, self.access.profile())
    }
}

fn generated_index_name(key: &ForeignKey, profile: &culprit_model::Profile) -> String {
    portable::generated_index_name(key, profile)
}

pub(crate) fn unindexed_fk_finding_id(key: &ForeignKey) -> Option<culprit_model::FindingId> {
    portable::unindexed_fk_finding_id(&declared_id(), key)
}

/// The advisor uses the same observed zero and reset bar as the finding.
pub(crate) fn parent_never_deletes_in(
    snapshot: &Snapshot,
    key: &ForeignKey,
    access: culprit_model::engine_access::EngineAccess,
) -> Option<String> {
    let parent = snapshot.table(&key.ref_schema, &key.ref_table).map(|row| (row.deletes, row.updates));
    portable::parent_quiet(parent, key, watched_long_enough_in(snapshot, access.profile()))
        .map(|quiet| portable::quiet_parent_sentence(&quiet, since_phrase_in(snapshot, access)))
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

/// Whether an index can serve the foreign key: it leads with the key columns, isn't disabled, and covers every row the
/// check can match. A filtered (partial) index can't, unless its filter only leaves out rows whose key is NULL (those
/// never match a parent row): checking a parent delete has to find soft-deleted children too.
pub(crate) fn fk_is_indexed(snapshot: &Snapshot, fk: &culprit_model::catalog::ForeignKey) -> bool {
    snapshot.indexes_on(&fk.schema, &fk.table).any(|i| {
        !i.is_disabled
            && leads_with(i, &fk.columns)
            && i.filter.as_deref().is_none_or(|f| only_excludes_null_keys(f, &fk.columns))
    })
}

pub(super) fn leads_with(i: &IndexStat, columns: &[String]) -> bool {
    portable::leads_with_keys(&i.key_names(), i.can_seek(columns), columns)
}

/// `([customer_id] IS NOT NULL)`, `(a IS NOT NULL AND b IS NOT NULL)`: a filter whose every condition is one of the key
/// columns being NOT NULL.
pub(super) fn only_excludes_null_keys(filter: &str, columns: &[String]) -> bool {
    portable::only_excludes_null_keys(filter, columns)
}

/// An index led by the key's columns that its filter keeps from serving the key.
pub(super) fn filtered_fk_index<'a>(
    snapshot: &'a Snapshot,
    fk: &'a culprit_model::catalog::ForeignKey,
) -> Option<&'a IndexStat> {
    snapshot.indexes_on(&fk.schema, &fk.table).find(|i| {
        leads_with(i, &fk.columns) && i.filter.as_deref().is_some_and(|f| !only_excludes_null_keys(f, &fk.columns))
    })
}

/// Whether the database checks the key when a parent row is deleted or re-keyed.
pub(crate) fn fk_is_enforced(snapshot: &Snapshot, fk: &culprit_model::catalog::ForeignKey) -> bool {
    portable::fk_is_enforced(&snapshot.constraints, fk)
}

/// The foreign keys the database checks (see [`fk_is_enforced`]) that have columns.
pub(crate) fn enforced_foreign_keys(snapshot: &Snapshot) -> impl Iterator<Item = &culprit_model::catalog::ForeignKey> {
    snapshot.foreign_keys.iter().filter(|fk| !fk.columns.is_empty() && fk_is_enforced(snapshot, fk))
}

/// Every foreign key no index can serve, with its child table's rows when known, largest first. A key repeated on the
/// same columns (a duplicate constraint), or whose columns lead another unindexed key on the same table (one index on
/// the longer key serves both), is listed once. A key the database doesn't check isn't listed.
/// Whether `q`'s captured plan shows no index serving `table` by `columns`: a step that reads the table in full looking
/// for rows by the key (its filter names a key column and keeps few of the rows it reads), or an index the engine
/// builds on those columns for itself on every run. The engine's own account, never the text alone; a statement without
/// a captured plan shows nothing. A full read that filters on something else, or on nothing (a report over every row,
/// the build side of a hash join), wouldn't use an index on the key. On SQLite, whose plans name no conditions, a
/// search through another index that isn't unique, by something other than the key, counts too when the statement
/// compares the key with a value: it reads every row that index finds and checks the key on each (`customer_id = ? AND
/// status = ?` searching an index on status).
pub(crate) fn plan_reads_whole(snapshot: &Snapshot, q: &QueryStat, table: &str, columns: &[String]) -> bool {
    plan_reads_whole_for(snapshot, q, check_query_plan(q, None), table, columns)
}

pub(crate) fn plan_reads_whole_in(
    snapshot: &Snapshot,
    q: &QueryStat,
    table: &str,
    columns: &[String],
    plans: culprit_model::engine_access::CheckPlans<'_>,
) -> bool {
    let plan = check_query_plan(q, Some(plans));
    plan_reads_whole_for(snapshot, q, plan, table, columns)
}

fn plan_reads_whole_for(
    snapshot: &Snapshot,
    q: &QueryStat,
    input: Option<PlanInput<'_>>,
    table: &str,
    columns: &[String],
) -> bool {
    let Some(input) = input else { return false };
    let leaf = |name: &str| {
        name.rsplit('.')
            .next()
            .unwrap_or(name)
            .trim_matches(|c| matches!(c, '[' | ']' | '"' | '`'))
            .to_ascii_lowercase()
    };
    portable::plan_reads_whole_wire(&snapshot.server.database, &q.text, input, table, columns, |table, index| {
        snapshot
            .indexes
            .iter()
            .find(|i| leaf(&i.table) == table && i.name.eq_ignore_ascii_case(index))
            .is_some_and(|i| !i.is_unique && !i.is_primary_key)
    })
}

pub(crate) fn unindexed_foreign_keys_in(
    snapshot: &Snapshot,
    access: culprit_model::engine_access::EngineAccess,
) -> Vec<(&ForeignKey, Option<f64>)> {
    // Absence needs the catalog of the key's own table: a source that failed, or (on YugabyteDB) one of its indexes
    // without sharding metadata, leaves the key unjudged.
    portable::select_unindexed(
        enforced_foreign_keys(snapshot),
        |fk| {
            !fk_is_indexed(snapshot, fk)
                && crate::analysis::evidence::index_catalog_for_table_in(snapshot, &fk.schema, &fk.table, access)
                    .is_none()
        },
        |fk| snapshot.table(&fk.schema, &fk.table).map(|row| (row.partition_of.is_some(), row.rows)),
    )
}

/// The statements that go through a foreign key, as its finding and the index advisor list them: those that use the
/// key (`advisor::uses_foreign_key`: a key column searched, a delete on the parent, a join of the two tables), except
/// one whose captured plan shows the index wouldn't serve it: a plan that reads the child some other way (the build
/// side of a hash join, a filter on another column) or never reads it at all. A plan that reads the child by the key
/// without an index ([`plan_reads_whole`]) is one it serves; a statement with no captured plan may be, and stays.
pub(crate) fn through_foreign_key_in<'a>(
    snapshot: &'a Snapshot,
    fk: &ForeignKey,
    access: culprit_model::engine_access::EngineAccess,
    plans: culprit_model::engine_access::CheckPlans<'_>,
) -> Vec<&'a QueryStat> {
    through_foreign_key_for(snapshot, fk, access.grammar(), Some(plans))
}

fn through_foreign_key_for<'a>(
    snapshot: &'a Snapshot,
    fk: &ForeignKey,
    grammar: &culprit_model::dialect::grammar::GrammarProfile,
    plans: Option<culprit_model::engine_access::CheckPlans<'_>>,
) -> Vec<&'a QueryStat> {
    crate::analysis::support::check_queries_touching(snapshot, &fk.schema, &fk.table, grammar, plans)
        .filter(|row| culprit_check_kit::index_findings::uses_foreign_key_in(grammar, &row.query.text, fk))
        .filter(|row| row.plan.is_none() || plan_reads_whole_for(snapshot, row.query, row.plan, &fk.table, &fk.columns))
        .map(|row| row.query)
        .collect()
}

#[cfg(test)]
mod admitted_policy_tests {
    use super::{
        EngineId, Snapshot, foreign_key_words, generated_index_name, portable, through_foreign_key_in, unindexed_fk,
        unindexed_fk_finding_id,
    };
    use culprit_model::engine_access::EngineAccess;

    fn access(engine: EngineId) -> EngineAccess {
        EngineAccess::admitted(culprit_portable_roster::builtin_roster().require(&engine).unwrap())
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
            let note = culprit_model::i18n::scope("en", culprit_sqlite_knowledge::foreign_key_words::key_opt_in);
            assert_eq!(finding.caveats.contains(&note), is_file);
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
        snapshot.workload.as_mut().unwrap().queries.truncate(1);
        let roster = culprit_portable_roster::builtin_roster();
        let plans = crate::CheckEngines::Admitted(&roster).plans();
        assert_eq!(
            through_foreign_key_in(&snapshot, &fk, access(culprit_portable_roster::engine_ids::MSSQL), plans).len(),
            1
        );
        assert!(
            through_foreign_key_in(&snapshot, &fk, access(culprit_portable_roster::engine_ids::CLICKHOUSE), plans)
                .is_empty()
        );
        let mssql = access(culprit_portable_roster::engine_ids::MSSQL);
        let mut foreign = fk.clone();
        foreign.schema = "public".into();
        assert!(through_foreign_key_in(&snapshot, &foreign, mssql, plans).is_empty());
        snapshot.workload.as_mut().unwrap().queries[0].text = "SELECT * FROM “orders” WHERE customer_id = 1".into();
        assert!(through_foreign_key_in(&snapshot, &fk, mssql, plans).is_empty());
        assert!(through_foreign_key_in(&snapshot, &foreign, mssql, plans).is_empty());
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
                    &generated_index_name(&fk, access(culprit_portable_roster::engine_ids::MSSQL).profile()),
                    foreign_key_words(access(culprit_portable_roster::engine_ids::MSSQL).profile()).explain,
                ),
                portable::fk_verify(
                    &crate::analysis::checks::indexes::wording::between_scans(&snapshot),
                    &fk,
                    slowed.first().map(|query| query.id.as_str()),
                    slowed.len(),
                    &generated_index_name(&fk, access(culprit_portable_roster::engine_ids::SQLITE).profile()),
                    foreign_key_words(access(culprit_portable_roster::engine_ids::SQLITE).profile()).explain,
                ),
            )
        });
        assert!(mssql[0].contains("IX_Orders_CustomerId"), "{}", mssql[0]);
        assert!(!mssql[0].contains("USING INDEX"));
        assert!(sqlite[0].contains("USING INDEX ix_orders_customerid"), "{}", sqlite[0]);
    }
}
