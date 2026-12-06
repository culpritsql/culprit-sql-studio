#[cfg(test)]
pub(crate) use crate::analysis::support::counters_may_be_reset;
pub(crate) use crate::analysis::support::{
    Handle, LargeIncludes, LockHolder, MEDIUM_MS_A_DAY, PlanStatistic, PredicateColumns, QueryImpact, SettingChange,
    amount_severity_of, app_queries_in, app_queries_with_profile, apply_query_impact, at_least_per_day_of, base_score,
    burst_hours, check_monitoring_query, check_queries_touching, check_query_plan, counted, counter_days,
    counter_days_for_rate, counter_days_since, counter_rate_per_day, counter_rate_per_day_since,
    counters_may_be_reset_in, counters_measure_a_day_in, create_filtered_index_sql_in, create_statement_index_sql_in,
    days_between, days_counted, drop_index_for_snapshot_in, drop_large_includes, drop_large_includes_in,
    find_lock_holder_in, finding, finding_with_facts, first_verb, fits_index_filter, how_many_in, index_name,
    index_work_is_material, is_monitoring_query_for_check, is_monitoring_query_in, is_monitoring_text,
    large_includes_in, log_lock_waits, log_next_waits_in, lower_set, main_statement, mentions_word, mssql, names_table,
    parse_epoch_seconds, per_day_is_measured, plan_statistics, predicate_columns, qualified_in, query_cost_context,
    query_cost_message, query_handle, query_handle_of, query_impact, query_refs, quote_in, ran_in_bursts, rate_per_day,
    rate_per_day_of, request_memory, runs_of, runs_of_all, runs_phrase, scans_sentence, scans_time_per_day,
    score_for_share, setting_change_in, severity_for_amount, severity_for_impact, severity_for_recent_time,
    severity_for_share, severity_for_share_of, severity_for_statement_share, severity_for_time, severity_for_time_of,
    since_phrase_in, source_coverage, statement_handle, statement_handle_of, statement_runs,
    statistics_maintenance_table, subject, summary_window_with, supports_online_index_in, too_rare_to_catch,
    top_findings_cost, top_findings_cost_message, top_findings_scans_message, top_findings_share, totals_basis,
    watched_days_in, window_phrase, write_target_in, write_targets_with, writes_per_day, writes_table_in,
};
pub(crate) use crate::{Finding, IndexStat, MissingIndex, NodeKind, QueryStat, SnapshotDraft as Snapshot};
pub(crate) use culprit_model::finding::{Category, CheckInfo};
pub(crate) use culprit_model::{Capability, EngineId, Fix, Severity, format, t};

pub(crate) mod diagnosis;
mod duplicate_index;
mod filtered_scan;
pub(crate) mod optimizer_catalog;
pub(crate) mod wording;
#[cfg(test)]
pub(crate) use crate::analysis::checks::mssql::parent::permits_table_index_advice;
pub(crate) use crate::analysis::checks::mssql::parent::permits_table_index_advice_in;
pub(crate) use filtered_scan::plan_target;
pub(crate) mod notes;
#[cfg(test)]
mod tests;
mod unindexed_fk;
mod unused_index;

pub use crate::analysis::checks::mssql::missing_index::missing_index_info;
pub(crate) use crate::analysis::checks::mssql::missing_index::{
    Candidate, MISSING_INDEX_DECLARATION, MissingIndexCheck, ParameterizedFilter, Remainder, asking_queries, bind,
    compared_to, is_literal, merge_candidates_in,
};
#[cfg(test)]
pub(crate) use crate::analysis::checks::mssql::missing_index::{
    compares_to_parameter, filter_equalities, merge_candidates, same_literal,
};
pub use duplicate_index::duplicate_index_info;
pub(crate) use duplicate_index::{DuplicateIndexCheck, duplicate_index_declaration, duplicate_index_finding_id};
use filtered_scan::leading_index_exists;
#[cfg(test)]
pub(crate) use filtered_scan::scan_groups;
pub(crate) use filtered_scan::{
    FilteredScanCheck, ScanGroup, bind_filtered, disabled_leading_index, filtered_scan_finding_id, leading_index,
    relation_target, scan_groups_in, scan_rows,
};
pub use filtered_scan::{filtered_scan_info, mark_measured_kept};
pub use unindexed_fk::unindexed_fk_info;
pub(crate) use unindexed_fk::{
    FK_OWN_FINDING_ROWS, UnindexedFkCheck, bind_foreign_keys, enforced_foreign_keys, fk_is_enforced, fk_is_indexed,
    parent_never_deletes_in, plan_reads_whole, plan_reads_whole_in, through_foreign_key_in, unindexed_fk_finding_id,
    unindexed_foreign_keys_in,
};
use unindexed_fk::{filtered_fk_index, leads_with, only_excludes_null_keys};
pub use unused_index::unused_index_info;
use unused_index::unused_indexes_in;
pub(crate) use unused_index::{
    UnusedCheck, UnusedIndexCheck, backs_foreign_key, bind_unused, invalid_index_finding_id, unused_index_finding_id,
};

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[super::BuiltinCheck] =
    &[&MissingIndexCheck, &FilteredScanCheck, &UnusedIndexCheck, &DuplicateIndexCheck, &UnindexedFkCheck];

pub(crate) use culprit_mssql::optimizer_index_check::MAX_INCLUDE;

pub(crate) use crate::engines::ExistingIndexAdvice as Widening;

/// The one way Culprit widens an existing index: rebuild it with `include` added to its included columns, keeping
/// everything else it is (unique or not, its filter, its keys in their order and direction, the columns it already
/// includes, and ONLINE where the edition has it), or bring it back when it is disabled. Fix SQL must never damage what
/// exists, so it refuses rather than guess:
///
/// - a clustered index or a primary key can't take included columns (SQL Server refuses to change a constraint's index
///   with DROP_EXISTING, and the clustered index already holds every column);
/// - only SQL Server rebuilds an index with new included columns in place (PostgreSQL would need a new index and
///   MySQL has no INCLUDE).
///
/// A disabled index (SQL Server DISABLE, a PostgreSQL index left invalid by a failed build, a MySQL invisible or
/// MariaDB ignored one) is brought back by a rebuild, or made visible again; on SQL Server the rebuild includes
/// `include` when it can. Used by the missing-index finding, the index advisor and the filtered-scan finding; a plan
/// insight that wants an index to cover a lookup can use it too.
#[cfg(test)]
pub(crate) fn widen_index(snapshot: &Snapshot, existing: &IndexStat, include: &[String]) -> Widening {
    widen_index_in(snapshot, crate::analysis::test_engine_access(snapshot), existing, include)
}

pub(crate) fn widen_index_in(
    snapshot: &Snapshot,
    access: crate::EngineAccess,
    existing: &IndexStat,
    include: &[String],
) -> Widening {
    widen_index_for(&snapshot.server, access, existing, include)
}

fn widen_index_for(
    server: &crate::ServerInfo,
    access: crate::EngineAccess,
    existing: &IndexStat,
    include: &[String],
) -> Widening {
    let engine = access.resolved();
    let Ok(server) = crate::ResolvedServer::open(server, engine) else {
        return Widening::Refused(t!("view.plan_advice.index.definitions_unavailable"));
    };
    let change = crate::engines::ExistingIndexChange::new(server, existing, include);
    crate::native_spec(engine).modify_existing_index(&change)
}

/// [`widen_index`] as a fix: the statement, or, where none is safe, the sentence that says why and no SQL.
#[cfg(test)]
pub(crate) fn widen_fix(snapshot: &Snapshot, existing: &IndexStat, include: &[String]) -> Fix {
    widen_fix_in(snapshot, crate::analysis::test_engine_access(snapshot), existing, include)
}

pub(crate) fn widen_fix_in(
    snapshot: &Snapshot,
    access: crate::EngineAccess,
    existing: &IndexStat,
    include: &[String],
) -> Fix {
    widen_fix_for(&snapshot.server, access, existing, include)
}

fn widen_fix_for(
    server: &crate::ServerInfo,
    access: crate::EngineAccess,
    existing: &IndexStat,
    include: &[String],
) -> Fix {
    match widen_index_for(server, access, existing, include) {
        Widening::Applicable(fix) => fix,
        Widening::Refused(why) => Fix { summary: why, sql: None, cost: None },
    }
}

/// Whether a table the statements behind a finding read is gone: the catalog no longer lists it, and they all stopped
/// running (a dropped table stops the statements that read it; one the catalog doesn't list, an indexed view, doesn't).
/// A table of that name in any schema counts as there (a plan can name one without its schema), and so does every table
/// when the scan read no catalog of tables, or no statement is shown.
pub(crate) fn table_gone(snapshot: &Snapshot, table: &str, statements: &[&QueryStat]) -> bool {
    !snapshot.tables.is_empty()
        && !snapshot.tables.iter().any(|t| t.name.eq_ignore_ascii_case(table))
        && !statements.is_empty()
        && statements.iter().all(|q| crate::analysis::query_is_history(snapshot, q))
}

/// The fix that creates an index on `keys` (including `include`) of a table for `statements`, with `summary`: the one
/// place an index to add is written. A table that is gone ([`table_gone`]) gets no SQL, which would fail: the fix says
/// so.
pub(crate) fn new_index_fix_in(
    snapshot: &Snapshot,
    access: crate::EngineAccess,
    target: (&str, &str),
    keys: &[String],
    include: &[String],
    statements: &[&QueryStat],
    summary: String,
) -> Fix {
    let (schema, table) = target;
    NewIndexAdvice::for_catalog(snapshot, access, schema, table, table_gone(snapshot, table, statements))
        .word(None, keys, include, summary)
}

/// The catalog rows admitted by the host. Views can share target selection without
/// gaining access to workload, capture sections or a second profile.
#[derive(Clone, Copy)]
pub(crate) struct IndexCatalogRows<'a> {
    pub tables: &'a [crate::TableStat],
    pub indexes: &'a [IndexStat],
}

impl<'a> IndexCatalogRows<'a> {
    pub fn from_snapshot(snapshot: &'a Snapshot) -> Self {
        Self { tables: &snapshot.tables, indexes: &snapshot.indexes }
    }

    pub fn table(self, schema: &str, table: &str) -> Option<&'a crate::TableStat> {
        self.tables.iter().find(|row| row.schema.eq_ignore_ascii_case(schema) && row.name.eq_ignore_ascii_case(table))
    }

    pub fn rows(self, schema: &str, table: &str) -> Option<f64> {
        self.table(schema, table).and_then(|row| row.rows)
    }

    pub fn target<'t>(self, schema: &'t str, table: &'t str) -> IndexTable<'t>
    where
        'a: 't,
    {
        IndexTable { schema, table, kind: self.table(schema, table).and_then(|row| row.kind.as_deref()) }
    }
}

/// Exact table identity and its selected table dialect, shared by checks and assembled views.
#[derive(Clone, Copy)]
pub(crate) struct IndexTable<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub kind: Option<&'a str>,
}

impl<'a> IndexTable<'a> {
    pub fn from_catalog(table: &'a crate::TableStat) -> Self {
        Self { schema: &table.schema, table: &table.name, kind: table.kind.as_deref() }
    }

    pub fn dialect(self, profile: &crate::Profile) -> &'static dyn crate::Dialect {
        profile.table_dialect(self.kind)
    }

    pub fn qualified(self, profile: &crate::Profile) -> String {
        self.dialect(profile).qualified(&[self.schema, self.table])
    }

    pub fn kit_target(self) -> culprit_check_kit::IndexTarget<'a> {
        culprit_check_kit::IndexTarget::Catalog { schema: self.schema, table: self.table, kind: self.kind }
    }

    pub fn create_index(
        self,
        profile: &crate::Profile,
        online: crate::Online,
        keys: &[String],
        include: &[String],
        wording: Option<&culprit_check_kit::Wording<'_>>,
    ) -> Option<String> {
        if let Some(wording) = wording {
            return wording.create_index(self.kit_target(), keys, include, None);
        }
        let name = index_name(self.table, keys);
        let name = if profile.preserves_generated_index_name_case() { name } else { name.to_ascii_lowercase() };
        self.dialect(profile).create_index_with_keys(
            &crate::NewIndex {
                target: &self.qualified(profile),
                unique: false,
                name: &name,
                keys,
                include,
                filter: None,
                online,
            },
            crate::dialect::IndexKeys::Catalog,
        )
    }
}

struct NewIndexAdvice<'a> {
    schema: String,
    table: String,
    kind: Option<&'a str>,
    profile: &'static crate::Profile,
    online: crate::Online,
    write_cost: Option<IndexWriteCost>,
    gone: bool,
}

impl<'a> NewIndexAdvice<'a> {
    fn for_catalog(snapshot: &'a Snapshot, access: crate::EngineAccess, schema: &str, table: &str, gone: bool) -> Self {
        let profile = access.profile();
        Self {
            schema: schema.to_owned(),
            table: table.to_owned(),
            kind: IndexCatalogRows::from_snapshot(snapshot).table(schema, table).and_then(|row| row.kind.as_deref()),
            profile,
            online: if supports_online_index_in(snapshot, profile) { crate::Online::Yes } else { crate::Online::No },
            write_cost: if gone { None } else { index_write_cost(snapshot, access, schema, table) },
            gone,
        }
    }

    fn target(&self) -> IndexTable<'_> {
        IndexTable { schema: &self.schema, table: &self.table, kind: self.kind }
    }

    fn sql(
        &self,
        wording: Option<&culprit_check_kit::Wording<'_>>,
        keys: &[String],
        include: &[String],
    ) -> Option<String> {
        self.target().create_index(self.profile, self.online, keys, include, wording)
    }

    fn write_cost(&self) -> Option<String> {
        self.write_cost.as_ref().map(IndexWriteCost::for_new_index)
    }

    fn word(
        &self,
        wording: Option<&culprit_check_kit::Wording<'_>>,
        keys: &[String],
        include: &[String],
        summary: String,
    ) -> Fix {
        if self.gone {
            return Fix {
                summary: t!("common.new_index.table_gone", table = format!("{}.{}", self.schema, self.table)),
                sql: None,
                cost: None,
            };
        }
        let mut cost = self.write_cost();
        if self.profile.requires_docdb_sharding_for_index_catalog() {
            let native = t!("common.new_index.ysql_cost");
            cost = Some(match cost {
                Some(cost) => [cost, native].join(" "),
                None => native,
            });
        }
        Fix { summary, sql: self.sql(wording, keys, include), cost }
    }
}

/// What an index to add costs the table's writes, for a fix whose SQL creates it ("this index"). A fix that only says
/// to add one, with no SQL, names it [`write_cost_of`]'s way: "this index" is said only beside the SQL that creates it.
#[cfg(test)]
pub(crate) fn write_cost(snapshot: &Snapshot, schema: &str, table: &str) -> Option<String> {
    write_cost_of(snapshot, schema, table, &t!("common.write_cost.this_index"))
}

/// [`write_cost`], with the index named as the fix names it: "this index" beside SQL that creates it, "any index you
/// add" for a fix that only says to add one.
#[cfg(test)]
pub(crate) fn write_cost_of(snapshot: &Snapshot, schema: &str, table: &str, index: &str) -> Option<String> {
    write_cost_of_in(snapshot, crate::analysis::test_engine_access(snapshot), schema, table, index)
}

pub(crate) fn write_cost_in(
    snapshot: &Snapshot,
    access: crate::EngineAccess,
    schema: &str,
    table: &str,
) -> Option<String> {
    index_write_cost(snapshot, access, schema, table).as_ref().map(IndexWriteCost::for_new_index)
}

#[cfg(test)]
fn write_cost_of_in(
    snapshot: &Snapshot,
    access: crate::EngineAccess,
    schema: &str,
    table: &str,
    index: &str,
) -> Option<String> {
    index_write_cost(snapshot, access, schema, table).map(|cost| cost.word(index))
}

pub(crate) use culprit_checks::indexes::wording::IndexWriteCost;

pub(crate) fn index_write_cost(
    snapshot: &Snapshot,
    access: crate::EngineAccess,
    schema: &str,
    table: &str,
) -> Option<IndexWriteCost> {
    let (writes, days) = measured_writes(snapshot, schema, table)?;
    let profile = access.profile();
    Some(IndexWriteCost::observed(
        format!("{schema}.{table}"),
        wording::CounterPeriod::from_snapshot(snapshot, access).portable(),
        writes,
        days,
        watched_long_enough_in(snapshot, profile),
        counters_may_be_reset_in(snapshot, profile),
        counters_measure_a_day_in(snapshot, days, profile),
    ))
}

/// Inserts, updates and deletes on a table since its counters started, and the days they cover (at least half an
/// hour, so a just-restarted server doesn't read as a write storm).
pub(crate) fn measured_writes(snapshot: &Snapshot, schema: &str, table: &str) -> Option<(f64, f64)> {
    let base = snapshot.indexes_on(schema, table).find(|i| i.is_clustered || i.is_primary_key).and_then(|i| i.writes);
    let row_writes = snapshot
        .table(schema, table)
        .and_then(|t| Some(t.inserts? + t.updates.unwrap_or(0.0) + t.deletes.unwrap_or(0.0)));
    let writes = base.or(row_writes)?;
    let days = counter_days_for_rate(snapshot)?;
    Some((writes, days))
}

/// Never read since the counters started, and not one the database needs for something else: a key, a constraint or
/// the table's storage. A filtered (partial) index counts: unread, it is only upkeep on every write it matches. No
/// reads says something only after a week of watching: an index that may be younger than that, or counters that started
/// less than a week ago (a restart, a failover, a statistics reset), haven't seen a weekly job run yet.
#[cfg(test)]
fn is_unused(snapshot: &Snapshot, i: &IndexStat) -> bool {
    is_unused_in(snapshot, i, {
        let engine_id = snapshot.server.engine.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
        let owner = roster.require(&engine_id).unwrap();
        owner.spec()
    })
}

pub(crate) fn is_unused_in(snapshot: &Snapshot, i: &IndexStat, profile: &crate::Profile) -> bool {
    diagnosis::usage(snapshot, profile).proves_unused(&diagnosis::search_index(i), &snapshot.taken_at)
}

/// Local zero or low counts cannot establish that other read-serving members do not use an index.
pub(crate) fn index_usage_covers_all_read_members(snapshot: &Snapshot) -> bool {
    snapshot.index_usage_scope() == Some(crate::operations::IndexUsageScope::AllReadMembers)
}

/// Days an index, and the counters watching it, must have existed before no reads says anything about it.
pub(crate) use culprit_checks::indexes::catalog::MIN_INDEX_DAYS;

/// Whether the usage counters have counted for a week ([`MIN_INDEX_DAYS`]). Unknown counts as not. On counters
/// performance_schema may have reset since the server started, the week is the statement digests' own counting
/// ([`crate::support::watched_days_in`]), never the server's uptime.
#[cfg(test)]
pub(crate) fn watched_long_enough(snapshot: &Snapshot) -> bool {
    watched_long_enough_in(snapshot, {
        let engine_id = snapshot.server.engine.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
        let owner = roster.require(&engine_id).unwrap();
        owner.spec()
    })
}

pub(crate) fn watched_long_enough_in(snapshot: &Snapshot, profile: &crate::Profile) -> bool {
    watched_days_in(snapshot, profile).is_some_and(|d| d >= MIN_INDEX_DAYS)
}

/// Days since the latest it may have been created, when a scan found reason to think it may be new.
fn index_age_days(snapshot: &Snapshot, i: &IndexStat) -> Option<f64> {
    diagnosis::search_index(i).age_days(&snapshot.taken_at)
}

/// It may have been created less than a week ago, so its usage counters say little yet.
pub(crate) fn too_new(snapshot: &Snapshot, i: &IndexStat) -> bool {
    index_age_days(snapshot, i).is_some_and(|d| d < MIN_INDEX_DAYS)
}

pub(crate) fn same_keys(a: &IndexStat, b: &IndexStat) -> bool {
    diagnosis::search_index(a).same_keys(&diagnosis::search_index(b))
}

/// Whether the index is a partition's copy of a partitioned index (PostgreSQL). Every partition gets one, and a cold
/// partition reads as unused because queries prune it, not because the index is useless; such copies can't be dropped
/// one by one either. They are judged at their parent, never alone.
pub(crate) fn is_partition_copy(i: &IndexStat) -> bool {
    i.partition_of.is_some()
}

pub(crate) fn redundant_indexes_in(snapshot: &Snapshot, engine: crate::EngineAccess) -> Vec<(&IndexStat, &IndexStat)> {
    let rows = diagnosis::search_rows(snapshot);
    let profile = engine.profile();
    culprit_checks::indexes::catalog::redundant(
        &rows,
        diagnosis::usage(snapshot, profile),
        &snapshot.taken_at,
        profile.supports_vacuum_and_not_valid_constraints(),
    )
    .into_iter()
    .map(|(a, b)| (&snapshot.indexes[a], &snapshot.indexes[b]))
    .collect()
}
