pub(crate) use crate::support::*;
pub(crate) use culprit_core::{
    Capability, Category, Check, CheckInfo, Confidence, Engine, Finding, Fix, IndexStat, Metric, MissingIndex,
    NodeKind, QueryStat, Severity, Snapshot, SubjectKind, Unit, format, t,
};

mod duplicate_index;
mod filtered_scan;
#[cfg(test)]
pub(crate) use crate::checks::mssql::parent::permits_table_index_advice;
pub(crate) use crate::checks::mssql::parent::permits_table_index_advice_in;
pub(crate) mod notes;
#[cfg(test)]
mod tests;
mod unindexed_fk;
mod unused_index;

pub use crate::checks::mssql::missing_index::*;
pub use duplicate_index::*;
pub use filtered_scan::*;
pub use unindexed_fk::*;
pub use unused_index::*;

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[&dyn Check] =
    &[&MissingIndexCheck, &FilteredScanCheck, &UnusedIndexCheck, &DuplicateIndexCheck, &UnindexedFkCheck];

pub(crate) const MAX_INCLUDE: usize = 6;

pub(crate) use culprit_core::engines::ExistingIndexAdvice as Widening;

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
pub(crate) fn widen_index(snapshot: &Snapshot, existing: &IndexStat, include: &[String]) -> Widening {
    widen_index_in(snapshot, snapshot.server.engine, existing, include)
}

pub(crate) fn widen_index_in(snapshot: &Snapshot, id: Engine, existing: &IndexStat, include: &[String]) -> Widening {
    let change = culprit_core::engines::ExistingIndexChange::new(&snapshot.server, existing, include);
    culprit_core::native_spec(id).modify_existing_index(&change)
}

/// [`widen_index`] as a fix: the statement, or, where none is safe, the sentence that says why and no SQL.
pub(crate) fn widen_fix(snapshot: &Snapshot, existing: &IndexStat, include: &[String]) -> Fix {
    widen_fix_in(snapshot, snapshot.server.engine, existing, include)
}

pub(crate) fn widen_fix_in(snapshot: &Snapshot, id: Engine, existing: &IndexStat, include: &[String]) -> Fix {
    match widen_index_in(snapshot, id, existing, include) {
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
        && statements.iter().all(|q| crate::query_is_history(snapshot, q))
}

/// The fix that creates an index on `keys` (including `include`) of a table for `statements`, with `summary`: the one
/// place an index to add is written. A table that is gone ([`table_gone`]) gets no SQL, which would fail: the fix says
/// so.
pub(crate) fn new_index_fix(
    snapshot: &Snapshot,
    schema: &str,
    table: &str,
    keys: &[String],
    include: &[String],
    statements: &[&QueryStat],
    summary: String,
) -> Fix {
    new_index_fix_with(snapshot, (schema, table), keys, include, statements, summary, None)
}

pub(crate) fn new_index_fix_in(
    snapshot: &Snapshot,
    access: culprit_core::EngineAccess,
    target: (&str, &str),
    keys: &[String],
    include: &[String],
    statements: &[&QueryStat],
    summary: String,
) -> Fix {
    new_index_fix_with(snapshot, target, keys, include, statements, summary, Some(access))
}

fn new_index_fix_with(
    snapshot: &Snapshot,
    (schema, table): (&str, &str),
    keys: &[String],
    include: &[String],
    statements: &[&QueryStat],
    summary: String,
    access: Option<culprit_core::EngineAccess>,
) -> Fix {
    if table_gone(snapshot, table, statements) {
        return Fix {
            summary: culprit_core::t!("common.new_index.table_gone", table = format!("{schema}.{table}")),
            sql: None,
            cost: None,
        };
    }
    let (mut cost, profile) = match access {
        Some(access) => (write_cost_in(snapshot, access, schema, table), access.profile()),
        None => (write_cost(snapshot, schema, table), snapshot.server.engine.spec()),
    };
    if profile.requires_docdb_sharding_for_index_catalog() {
        let native = culprit_core::t!("common.new_index.ysql_cost");
        cost = Some(match cost {
            Some(cost) => [cost, native].join(" "),
            None => native,
        });
    }
    Fix { summary, sql: create_index_sql_in(snapshot, schema, table, keys, include, profile), cost }
}

/// What an index to add costs the table's writes, for a fix whose SQL creates it ("this index"). A fix that only says
/// to add one, with no SQL, names it [`write_cost_of`]'s way: "this index" is said only beside the SQL that creates it.
pub(crate) fn write_cost(snapshot: &Snapshot, schema: &str, table: &str) -> Option<String> {
    write_cost_of(snapshot, schema, table, &t!("common.write_cost.this_index"))
}

/// [`write_cost`], with the index named as the fix names it: "this index" beside SQL that creates it, "any index you
/// add" for a fix that only says to add one.
pub(crate) fn write_cost_of(snapshot: &Snapshot, schema: &str, table: &str, index: &str) -> Option<String> {
    write_cost_of_with(snapshot, schema, table, index, None)
}

pub(crate) fn write_cost_in(
    snapshot: &Snapshot,
    access: culprit_core::EngineAccess,
    schema: &str,
    table: &str,
) -> Option<String> {
    write_cost_of_in(snapshot, access, schema, table, &t!("common.write_cost.this_index"))
}

pub(crate) fn write_cost_of_in(
    snapshot: &Snapshot,
    access: culprit_core::EngineAccess,
    schema: &str,
    table: &str,
    index: &str,
) -> Option<String> {
    write_cost_of_with(snapshot, schema, table, index, Some(access))
}

fn write_cost_of_with(
    snapshot: &Snapshot,
    schema: &str,
    table: &str,
    index: &str,
    access: Option<culprit_core::EngineAccess>,
) -> Option<String> {
    let (writes, days) = measured_writes(snapshot, schema, table)?;
    // Counters that may have been reset since the server started (performance_schema's, with its statements) cover a
    // span nobody knows: no length is said, and no absence claimed before a week of the statements' own counting.
    let profile = access.map_or_else(|| snapshot.server.engine.spec(), culprit_core::EngineAccess::profile);
    let reset = counters_may_be_reset_in(snapshot, profile);
    // No writes says the table gets none only after a week of counters (`watched_long_enough`: on counters that may
    // have been reset, a week of the digests'): a weekly job has had its chance to run.
    let name = format!("{schema}.{table}");
    if writes <= 0.0 && watched_long_enough_in(snapshot, profile) {
        let since = access.map_or_else(|| since_phrase(snapshot), |access| since_phrase_in(snapshot, access));
        return Some(t!("common.write_cost.none", table = name, since = since, index = index));
    }
    if writes <= 0.0 && reset {
        return Some(t!("common.write_cost.none_maybe_reset", table = name, index = index));
    }
    if writes <= 0.0 {
        return Some(t!(
            "common.write_cost.none_too_short",
            table = name,
            span = format::duration(days * 86_400_000.0),
            index = index
        ));
    }
    Some(t!(
        "common.write_cost.some",
        table = name,
        how_many = access.map_or_else(
            || how_many(snapshot, writes, days, culprit_core::key!("common.noun.write")),
            |access| how_many_in(snapshot, writes, days, culprit_core::key!("common.noun.write"), access)
        ),
        index = index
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
        let engine_id = snapshot.server.engine;
        let roster = culprit_core::Roster::new([engine_id]).unwrap();
        let owner = roster.require(&engine_id).unwrap();
        owner.spec()
    })
}

pub(crate) fn is_unused_in(snapshot: &Snapshot, i: &IndexStat, profile: &culprit_core::Profile) -> bool {
    let is_candidate = !i.is_primary_key && !i.is_unique && !i.is_clustered && !i.is_disabled && !is_partition_copy(i);
    is_candidate
        && index_usage_covers_all_read_members(snapshot)
        && i.reads == Some(0.0)
        && i.size_bytes.unwrap_or(0.0) >= 64.0 * 1024.0
        && !too_new(snapshot, i)
        && watched_long_enough_in(snapshot, profile)
}

/// Local zero or low counts cannot establish that other read-serving members do not use an index.
pub(crate) fn index_usage_covers_all_read_members(snapshot: &Snapshot) -> bool {
    snapshot.index_usage_scope() == Some(culprit_core::operations::IndexUsageScope::AllReadMembers)
}

/// Days an index, and the counters watching it, must have existed before no reads says anything about it.
pub(crate) const MIN_INDEX_DAYS: f64 = 7.0;

/// Whether the usage counters have counted for a week ([`MIN_INDEX_DAYS`]). Unknown counts as not. On counters
/// performance_schema may have reset since the server started, the week is the statement digests' own counting
/// ([`crate::support::watched_days_in`]), never the server's uptime.
#[cfg(test)]
pub(crate) fn watched_long_enough(snapshot: &Snapshot) -> bool {
    watched_long_enough_in(snapshot, {
        let engine_id = snapshot.server.engine;
        let roster = culprit_core::Roster::new([engine_id]).unwrap();
        let owner = roster.require(&engine_id).unwrap();
        owner.spec()
    })
}

pub(crate) fn watched_long_enough_in(snapshot: &Snapshot, profile: &culprit_core::Profile) -> bool {
    watched_days_in(snapshot, profile).is_some_and(|d| d >= MIN_INDEX_DAYS)
}

/// Days since the latest it may have been created, when a scan found reason to think it may be new.
fn index_age_days(snapshot: &Snapshot, i: &IndexStat) -> Option<f64> {
    days_between(i.created_at_latest.as_deref()?, &snapshot.taken_at).map(|d| d.max(0.0))
}

/// It may have been created less than a week ago, so its usage counters say little yet.
pub(crate) fn too_new(snapshot: &Snapshot, i: &IndexStat) -> bool {
    index_age_days(snapshot, i).is_some_and(|d| d < MIN_INDEX_DAYS)
}

pub(crate) fn definitions(list: &[&IndexStat]) -> Option<String> {
    let defs: Vec<String> = list.iter().filter_map(|i| i.definition.clone()).collect();
    (!defs.is_empty()).then(|| defs.join(";\n") + ";")
}

pub(crate) fn same_keys(a: &IndexStat, b: &IndexStat) -> bool {
    a.columns.len() == b.columns.len()
        && a.columns.iter().zip(&b.columns).all(|(x, y)| x.eq_ignore_ascii_case(y))
        && same_opclasses(a, b, a.columns.len())
}

/// Whether the first `n` keys of `a` and `b` use the same operator class and collation. On the same column,
/// `text_pattern_ops` (or `COLLATE "C"`) serves `LIKE 'abc%'` and the default serves ORDER BY and range reads: two
/// indexes that differ there serve different queries, and neither duplicates the other.
pub(crate) fn same_opclasses(a: &IndexStat, b: &IndexStat, n: usize) -> bool {
    let class = |i: &IndexStat, k: usize| {
        i.opclasses.as_ref().and_then(|v| v.get(k)).map(|c| c.trim().to_ascii_lowercase()).unwrap_or_default()
    };
    a.same_sharding(b) && (0..n).all(|k| class(a, k) == class(b, k))
}

/// Whether the index is a partition's copy of a partitioned index (PostgreSQL). Every partition gets one, and a cold
/// partition reads as unused because queries prune it, not because the index is useless; such copies can't be dropped
/// one by one either. They are judged at their parent, never alone.
pub(crate) fn is_partition_copy(i: &IndexStat) -> bool {
    i.partition_of.is_some()
}

/// `b` makes `a` redundant when a's keys are a leading prefix of b's keys and everything a includes is available in b.
/// A hash index finds a whole key only, never a prefix of one: a longer hash index serves none of a shorter one's
/// lookups (only the same keys make one redundant).
fn makes_redundant(b: &IndexStat, a: &IndexStat) -> bool {
    if b.columns.len() < a.columns.len() {
        return false;
    }
    let hash = |i: &IndexStat| i.kind.to_ascii_lowercase().contains("hash");
    if (hash(a) || hash(b)) && b.columns.len() != a.columns.len() {
        return false;
    }
    let prefix = a.columns.iter().zip(&b.columns).all(|(x, y)| x.eq_ignore_ascii_case(y))
        && same_opclasses(a, b, a.columns.len());
    let available: Vec<String> = b.key_names().iter().map(|s| s.to_string()).chain(b.include.iter().cloned()).collect();
    let includes_ok = a.include.iter().all(|c| available.iter().any(|x| x.eq_ignore_ascii_case(c)));
    prefix && includes_ok
}

/// Between two identical indexes, drop the one that is less used, then the one with the later name, so exactly one finding is produced.
fn prefer_drop(a: &IndexStat, b: &IndexStat) -> bool {
    if b.is_unique || b.is_primary_key {
        return true;
    }
    let (ra, rb) = (a.reads.unwrap_or(0.0), b.reads.unwrap_or(0.0));
    if ra != rb {
        return ra < rb;
    }
    a.name > b.name
}

/// Indexes another index makes redundant, mapped to the index that covers them. Shared by the duplicate and unused checks so an index is reported once.
///
/// The keeper is never a clustered index (InnoDB's PRIMARY included, which MySQL reports with the same kind as any
/// other): seeking it reads whole rows, so a narrow index on its leading columns serves reads it can't serve as cheaply.
pub fn redundant_indexes(snapshot: &Snapshot) -> Vec<(&IndexStat, &IndexStat)> {
    redundant_indexes_in(snapshot, culprit_core::EngineAccess::for_legacy_entry(snapshot.server.engine))
}

pub(crate) fn redundant_indexes_in(
    snapshot: &Snapshot,
    engine: culprit_core::EngineAccess,
) -> Vec<(&IndexStat, &IndexStat)> {
    let postgres = engine.profile().supports_vacuum_and_not_valid_constraints();
    let mut out = Vec::new();
    for a in &snapshot.indexes {
        if a.is_primary_key
            || (a.is_unique && !(postgres && a.is_disabled))
            || a.is_clustered
            || (a.is_disabled && !postgres)
            || a.columns.is_empty()
            || is_partition_copy(a)
        {
            continue;
        }
        let keeper = snapshot
            .indexes_on(&a.schema, &a.table)
            .filter(|b| b.name != a.name && !b.is_disabled && !b.is_clustered && b.same_filter(a) && b.kind == a.kind)
            .filter(|b| !a.is_unique || (b.is_unique && same_keys(a, b)))
            .find(|b| makes_redundant(b, a) && (a.is_disabled || !same_keys(a, b) || prefer_drop(a, b)))
            // A read index isn't redundant to one nothing reads: drop the unread one instead (the unused check says so).
            .filter(|b| {
                a.is_disabled || !(is_unused_in(snapshot, b, engine.profile()) && a.reads.is_some_and(|r| r > 0.0))
            });
        if let Some(b) = keeper {
            out.push((a, b));
        }
    }
    out
}
