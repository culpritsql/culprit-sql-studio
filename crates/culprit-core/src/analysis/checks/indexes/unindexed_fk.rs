//! Supply admitted relation, plan, and counter evidence to the portable foreign-key rule.
use super::wording::CounterPeriod;
use super::{
    Capability, Category, CheckInfo, EngineId, Finding, IndexStat, IndexWriteCost, NewIndexAdvice, NodeKind, QueryStat,
    Snapshot, check_queries_touching, check_query_plan, counter_days, counter_days_for_rate, counters_measure_a_day_in,
    diagnosis, index_name, index_write_cost, lower_set, query_impact, severity_for_impact, since_phrase_in,
    watched_long_enough_in,
};
use crate::ForeignKey;
use crate::analysis::evidence::Requirement as Evidence;
use crate::analysis::plan_presentation::PlanInput;
use culprit_checks::indexes::foreign_keys as portable;
use culprit_checks::indexes::scan_heavy::QueryImpact as PortableImpact;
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

fn run(source: crate::ResolvedSnapshot<'_>, scan: &culprit_check_kit::Scan<'_>) -> crate::Result<Vec<Finding>> {
    let check = bind_foreign_keys(source, scan.base())?;
    Ok(culprit_checks::analyze(scan, source.roster(), &[&check])?.into_iter().map(Finding::from).collect())
}

pub(crate) fn bind_foreign_keys<'a>(
    source: crate::ResolvedSnapshot<'a>,
    base: &'a crate::SnapshotBase,
) -> crate::Result<portable::ForeignKeyCheck<'a, impl portable::Measurements<'a>>> {
    let snapshot = source.wire();
    let access = crate::EngineAccess::admitted(source.engine());
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    let days = counter_days(snapshot);
    let counters = portable::CounterEvidence {
        period: CounterPeriod::from_snapshot(snapshot, access).portable(),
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

fn foreign_key_words(profile: &crate::Profile) -> portable::ForeignKeyWords {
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
    access: crate::EngineAccess,
    plans: crate::CheckPlans<'a>,
    base: &'a crate::SnapshotBase,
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
    fn create_sql(&self, key: &ForeignKey) -> Option<String> {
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

fn generated_index_name(key: &ForeignKey, profile: &crate::Profile) -> String {
    let name = index_name(&key.table, &key.columns);
    if profile.preserves_generated_index_name_case() { name } else { name.to_ascii_lowercase() }
}

pub(crate) fn unindexed_fk_finding_id(key: &ForeignKey) -> Option<crate::FindingId> {
    let table = format!("{}.{}", key.schema, key.table);
    crate::FindingId::new(&declared_id(), &super::diagnosis::index_columns_subject_key(&table, &key.columns)).ok()
}

/// The advisor uses the same observed zero and reset bar as the finding.
pub(crate) fn parent_never_deletes_in(
    snapshot: &Snapshot,
    key: &ForeignKey,
    access: crate::EngineAccess,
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
            crate::EngineAccess::admitted(owner),
            crate::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

/// Whether an index can serve the foreign key: it leads with the key columns, isn't disabled, and covers every row the
/// check can match. A filtered (partial) index can't, unless its filter only leaves out rows whose key is NULL (those
/// never match a parent row): checking a parent delete has to find soft-deleted children too.
pub(crate) fn fk_is_indexed(snapshot: &Snapshot, fk: &crate::ForeignKey) -> bool {
    snapshot.indexes_on(&fk.schema, &fk.table).any(|i| {
        !i.is_disabled
            && leads_with(i, &fk.columns)
            && i.filter.as_deref().is_none_or(|f| only_excludes_null_keys(f, &fk.columns))
    })
}

pub(super) fn leads_with(i: &IndexStat, columns: &[String]) -> bool {
    let keys = i.key_names();
    keys.len() >= columns.len()
        && i.can_seek(columns)
        && lower_set(&keys[..columns.len()].iter().map(|s| s.to_string()).collect::<Vec<_>>()) == lower_set(columns)
}

/// `([customer_id] IS NOT NULL)`, `(a IS NOT NULL AND b IS NOT NULL)`: a filter whose every condition is one of the key
/// columns being NOT NULL.
pub(super) fn only_excludes_null_keys(filter: &str, columns: &[String]) -> bool {
    let plain: String = filter
        .chars()
        .filter(|c| !matches!(c, '[' | ']' | '"' | '`' | '(' | ')'))
        .collect::<String>()
        .to_ascii_lowercase();
    let words: Vec<&str> = plain.split_whitespace().collect();
    words.split(|w| *w == "and").all(|condition| match condition {
        [column, "is", "not", "null"] => {
            let name = column.rsplit('.').next().unwrap_or(column);
            columns.iter().any(|c| c.eq_ignore_ascii_case(name))
        }
        _ => false,
    })
}

/// An index led by the key's columns that its filter keeps from serving the key.
pub(super) fn filtered_fk_index<'a>(snapshot: &'a Snapshot, fk: &'a crate::ForeignKey) -> Option<&'a IndexStat> {
    snapshot.indexes_on(&fk.schema, &fk.table).find(|i| {
        leads_with(i, &fk.columns) && i.filter.as_deref().is_some_and(|f| !only_excludes_null_keys(f, &fk.columns))
    })
}

/// Whether the database checks the key when a parent row is deleted or re-keyed. SQL Server's NOCHECK CONSTRAINT
/// switches a foreign key off entirely (`sys.foreign_keys.is_disabled`, read with the untrusted constraints): nothing
/// looks for child rows then, so nothing needs an index for it. A key that is only untrusted (added WITH NOCHECK) is
/// still checked on every delete.
pub(crate) fn fk_is_enforced(snapshot: &Snapshot, fk: &crate::ForeignKey) -> bool {
    !snapshot.constraints.iter().any(|c| {
        c.kind == crate::ConstraintKind::ForeignKey
            && c.disabled
            && c.name.eq_ignore_ascii_case(&fk.name)
            && c.schema.eq_ignore_ascii_case(&fk.schema)
            && c.table.eq_ignore_ascii_case(&fk.table)
    })
}

/// The foreign keys the database checks (see [`fk_is_enforced`]) that have columns.
pub(crate) fn enforced_foreign_keys(snapshot: &Snapshot) -> impl Iterator<Item = &crate::ForeignKey> {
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
    plans: crate::CheckPlans<'_>,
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
    let plan = input.wire();
    let leaf = |name: &str| {
        name.rsplit('.')
            .next()
            .unwrap_or(name)
            .trim_matches(|c| matches!(c, '[' | ']' | '"' | '`'))
            .to_ascii_lowercase()
    };
    let table = leaf(table);
    // A key column as a whole word in `text`, and with `valued`, compared with a value (`customer_id" = ?`), not with
    // another column (a join's ON).
    let names = |text: &str, valued: bool| {
        let text = text.to_ascii_lowercase();
        columns.iter().any(|c| {
            let c = c.to_ascii_lowercase();
            text.match_indices(&c).any(|(at, _)| {
                let word = |ch: Option<char>| ch.is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_');
                let rest = &text[at + c.len()..];
                if word(text[..at].chars().last()) || word(rest.chars().next()) {
                    return false;
                }
                !valued || {
                    let rest = rest.trim_start_matches(['"', '`', ']']).trim_start();
                    rest.strip_prefix('=').is_some_and(|v| {
                        v.trim_start()
                            .starts_with(|ch: char| matches!(ch, '?' | '$' | '\'' | ':' | '@') || ch.is_ascii_digit())
                    }) || rest.starts_with("in (")
                }
            })
        })
    };
    // SQLite's plans name no conditions: there the statement says what it looks the rows up by.
    let view = input.admitted_view();
    let omits_filter_predicates = view.policy().plan_omits_filter_predicates();
    let by_key = |n: &crate::PlanNode| {
        let names_key = if omits_filter_predicates {
            names(&q.text, true)
        } else {
            [n.predicate.as_deref(), n.seek_predicate.as_deref()].into_iter().flatten().any(|f| names(f, false))
        };
        names_key && n.kept_share().is_none_or(|k| k <= crate::plan::INDEX_KEEPS_AT_MOST)
    };
    // An index of the table's in the catalog that holds a key value more than once: a search through it can find many
    // rows. The rowid and primary key (SQLite's plan names them so) find one.
    let not_unique = |index: &str| {
        snapshot
            .indexes
            .iter()
            .find(|i| leaf(&i.table) == table && i.name.eq_ignore_ascii_case(index))
            .is_some_and(|i| !i.is_unique && !i.is_primary_key)
    };
    let searches_past_key = |n: &crate::PlanNode| {
        omits_filter_predicates
            && n.kind == NodeKind::Seek
            && n.names.index.as_ref().is_some_and(|name| not_unique(name.as_str()))
            && !n.seek_predicate.as_deref().is_some_and(|s| names(s, false))
            && names(&q.text, true)
    };
    plan.nodes().iter().any(|n| {
        n.names.relation.as_ref().is_some_and(|relation| {
            relation.relation.as_str().eq_ignore_ascii_case(&table)
                && relation.catalog.as_ref().is_none_or(|catalog| catalog.as_str() == snapshot.server.database)
        }) && ((n.kind == NodeKind::Scan && by_key(n)) || searches_past_key(n))
    }) || culprit_plans::insights::engine_built_indexes(plan).iter().any(|b| {
        leaf(&b.table) == table
            && b.keys.len() >= columns.len()
            && b.keys.iter().zip(columns).all(|(k, c)| k.eq_ignore_ascii_case(c))
    })
}

pub(crate) fn unindexed_foreign_keys_in(
    snapshot: &Snapshot,
    access: crate::EngineAccess,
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
    access: crate::EngineAccess,
    plans: crate::CheckPlans<'_>,
) -> Vec<&'a QueryStat> {
    through_foreign_key_for(snapshot, fk, access.grammar(), Some(plans))
}

fn through_foreign_key_for<'a>(
    snapshot: &'a Snapshot,
    fk: &ForeignKey,
    grammar: &crate::dialect::GrammarProfile,
    plans: Option<crate::CheckPlans<'_>>,
) -> Vec<&'a QueryStat> {
    crate::analysis::support::check_queries_touching(snapshot, &fk.schema, &fk.table, grammar, plans)
        .filter(|(q, _)| crate::analysis::advisor::uses_foreign_key_in(grammar, &q.text, fk))
        .filter(|(q, plan)| plan.is_none() || plan_reads_whole_for(snapshot, q, *plan, &fk.table, &fk.columns))
        .map(|(q, _)| q)
        .collect()
}

#[cfg(test)]
mod admitted_policy_tests {
    use super::{
        Capability, Category, CheckInfo, CounterPeriod, EngineId, Evidence, FK_OWN_FINDING_ROWS, Finding, ForeignKey,
        ForeignKeys, ID, IndexStat, IndexWriteCost, NewIndexAdvice, NodeKind, PlanInput, PortableImpact, PortableIndex,
        PortableQuery, QueryStat, Snapshot, UnindexedFkCheck, bind_foreign_keys, check_queries_touching,
        check_query_plan, counter_days, counter_days_for_rate, counters_measure_a_day_in, declared_id, diagnosis,
        enforced_foreign_keys, explain, filtered_fk_index, fk_is_enforced, fk_is_indexed, foreign_key_words,
        generated_index_name, index_name, index_write_cost, leads_with, lower_set, only_excludes_null_keys,
        plan_reads_whole_for, plan_reads_whole_in, portable, query_impact, run, severity_for_impact, since_phrase_in,
        t, through_foreign_key_for, through_foreign_key_in, unindexed_fk, unindexed_fk_finding_id, unindexed_fk_info,
        watched_long_enough_in, wording,
    };
    use crate::EngineAccess;

    fn access(engine: EngineId) -> EngineAccess {
        EngineAccess::admitted(culprit_portable_roster::builtin_roster().require(&engine).unwrap())
    }

    #[test]
    fn foreign_key_roles_and_native_notes_follow_the_admitted_engine() {
        for engine in [crate::engine_ids::POSTGRES, crate::engine_ids::SQLITE] {
            let is_file = engine == crate::engine_ids::SQLITE;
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
            let finding = crate::i18n::scope("en", || unindexed_fk(&snapshot))
                .into_iter()
                .find(|finding| Some(&finding.id) == unindexed_fk_finding_id(&key).as_ref())
                .expect("an observed large child with no index needs its own finding");
            assert_eq!(finding.facts.index_advice, Some(crate::IndexAdviceRole::Add));
            let note = crate::i18n::scope("en", culprit_sqlite_knowledge::foreign_key_words::key_opt_in);
            assert_eq!(finding.caveats.contains(&note), is_file);
        }
    }

    #[test]
    fn large_key_query_lookup_uses_the_admitted_grammar() {
        let mut snapshot = crate::analysis::waits::snapshot_with(crate::engine_ids::MSSQL);
        let mut fk = crate::analysis::waits::snapshot_with(crate::engine_ids::POSTGRES).foreign_keys.remove(0);
        fk.table = "orders".into();
        fk.columns = vec!["customer_id".into()];
        let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
        query.text = "SELECT * FROM “orders” WHERE customer_id = 1".into();
        query.plan = None;
        snapshot.workload.as_mut().unwrap().queries.truncate(1);
        let roster = culprit_portable_roster::builtin_roster();
        let plans = crate::CheckEngines::Admitted(&roster).plans();
        assert_eq!(through_foreign_key_in(&snapshot, &fk, access(crate::engine_ids::MSSQL), plans).len(), 1);
        assert!(through_foreign_key_in(&snapshot, &fk, access(crate::engine_ids::CLICKHOUSE), plans).is_empty());
    }

    #[test]
    fn large_key_verification_uses_the_admitted_index_name_and_explain_style() {
        let snapshot = crate::analysis::waits::snapshot_with(crate::engine_ids::MSSQL);
        let mut fk = crate::analysis::waits::snapshot_with(crate::engine_ids::POSTGRES).foreign_keys.remove(0);
        fk.table = "Orders".into();
        fk.columns = vec!["CustomerId".into()];
        let slowed = [&snapshot.queries()[0]];
        let (mssql, sqlite) = crate::i18n::scope("en", || {
            (
                portable::fk_verify(
                    &crate::analysis::checks::indexes::wording::between_scans(&snapshot),
                    &fk,
                    slowed.first().map(|query| query.id.as_str()),
                    slowed.len(),
                    &generated_index_name(&fk, access(crate::engine_ids::MSSQL).profile()),
                    foreign_key_words(access(crate::engine_ids::MSSQL).profile()).explain,
                ),
                portable::fk_verify(
                    &crate::analysis::checks::indexes::wording::between_scans(&snapshot),
                    &fk,
                    slowed.first().map(|query| query.id.as_str()),
                    slowed.len(),
                    &generated_index_name(&fk, access(crate::engine_ids::SQLITE).profile()),
                    foreign_key_words(access(crate::engine_ids::SQLITE).profile()).explain,
                ),
            )
        });
        assert!(mssql[0].contains("IX_Orders_CustomerId"), "{}", mssql[0]);
        assert!(!mssql[0].contains("USING INDEX"));
        assert!(sqlite[0].contains("USING INDEX ix_orders_customerid"), "{}", sqlite[0]);
    }
}
