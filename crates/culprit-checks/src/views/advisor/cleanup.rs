//! The advisor presents one cleanup per covered, overlapping, unused or invalid index.
//! Catalog decisions and reversible SQL are shared with the diagnoses that supply the links.
use super::same_table;
use crate::indexes::catalog::{CatalogReview, IndexFinding, SearchIndex};
use culprit_model::reports::advice::{CleanupKind, IndexCandidate, IndexCleanup};
use culprit_model::{AdviceSql, IndexState, ServerInfo, format, t};
use std::collections::HashSet;

pub fn index_cleanups<'a>(
    catalog: &CatalogReview<'_>,
    server: &ServerInfo,
    since: &str,
    candidates: &[IndexCandidate],
    table_kind: impl Fn(&str, &str) -> Option<&'a str>,
    link: impl Fn(usize, IndexFinding) -> Option<String>,
) -> Vec<IndexCleanup> {
    let profile = catalog.profile;
    let Ok(server) = profile.server_policy(server) else { return Vec::new() };
    let reversible =
        |row: &SearchIndex<'_>| row.reversible_cleanup(profile, server, table_kind(row.schema, row.table)).sql;
    let drop_sql = |row: &SearchIndex<'_>| row.drop_sql(profile, table_kind(row.schema, row.table));
    let mut cleanups = Vec::new();
    let mut listed = HashSet::new();
    for &(position, keeper) in catalog.covered() {
        let row = &catalog.rows[position];
        let other = &catalog.rows[keeper];
        let exact = row.same_keys(other);
        // An unread keeper makes a reversible first step important. It cannot establish
        // the read history of a younger index or one without measured counters.
        let keeper_unused = catalog.usage.proves_unused(other, catalog.taken_at);
        let both_unused = keeper_unused && catalog.usage.proves_unused(row, catalog.taken_at);
        let (kind, reason) = covered_reason(exact, both_unused, since, other.name);
        let caveats = if kind == CleanupKind::Prefix {
            vec![t!("view.advisor.cleanup.prefix_caveat", index = row.name)]
        } else {
            Vec::new()
        };
        cleanups.push(cleanup(
            row,
            kind,
            Some(other),
            reason,
            if keeper_unused { reversible(row) } else { drop_sql(row) },
            caveats,
            link(position, IndexFinding::Duplicate),
        ));
        listed.insert(row.identity());
    }
    for (position, keeper) in catalog.overlapping() {
        let row = &catalog.rows[position];
        let other = &catalog.rows[keeper];
        let reason = t!(
            "view.advisor.cleanup.overlap",
            reads = format::count(row.reads.unwrap_or(0.0)),
            other = other.name,
            other_reads = format::count(other.reads.unwrap_or(0.0)),
            key = row.keys().next().unwrap_or_default()
        );
        cleanups.push(cleanup(
            row,
            CleanupKind::Overlap,
            Some(other),
            reason,
            reversible(row),
            vec![t!("view.advisor.cleanup.overlap_caveat", index = row.name)],
            link(position, IndexFinding::Overlapping),
        ));
        listed.insert(row.identity());
    }
    for position in catalog.unused() {
        let row = &catalog.rows[position];
        if listed.contains(&row.identity()) {
            continue;
        }
        let table_name = format!("{}.{}", row.schema, row.table);
        let reason = match row.writes.filter(|writes| *writes > 0.0) {
            Some(writes) => t!(
                "view.advisor.cleanup.unused_maintained",
                since = since,
                writes = format::count(writes),
                table = &table_name
            ),
            None => t!("view.advisor.cleanup.unused", since = since, table = &table_name),
        };
        let caveats = catalog
            .backing_foreign_key(position)
            .map(|fk| vec![t!("view.advisor.cleanup.foreign_key_caveat", key = &fk.name)])
            .unwrap_or_default();
        cleanups.push(cleanup(
            row,
            CleanupKind::Unused,
            None,
            reason,
            reversible(row),
            caveats,
            link(position, IndexFinding::Unused),
        ));
    }
    if catalog.usage.covers_week() && profile.inactive_index_state(server) == IndexState::Invalid {
        for (position, row) in catalog.rows.iter().enumerate() {
            if !row.disabled
                || row.primary
                || row.partition
                || listed.contains(&row.identity())
                || being_widened(row, candidates)
            {
                continue;
            }
            let reason = if row.maintained != Some(false) {
                let table_name = format!("{}.{}", row.schema, row.table);
                t!("view.advisor.cleanup.invalid_maintained", table = &table_name)
            } else {
                t!("view.advisor.cleanup.invalid")
            };
            cleanups.push(cleanup(
                row,
                CleanupKind::Unused,
                None,
                reason,
                drop_sql(row),
                Vec::new(),
                link(position, IndexFinding::Invalid),
            ));
        }
    }
    cleanups.sort_by(|a, b| b.size_bytes.unwrap_or(0.0).total_cmp(&a.size_bytes.unwrap_or(0.0)));
    cleanups
}

fn covered_reason(exact: bool, both_unused: bool, since: &str, other: &str) -> (CleanupKind, String) {
    match (exact, both_unused) {
        (true, true) => {
            (CleanupKind::Unused, t!("view.advisor.cleanup.unused_same_keys", since = since, other = other))
        }
        (false, true) => (CleanupKind::Unused, t!("view.advisor.cleanup.unused_prefix", since = since, other = other)),
        (true, false) => (CleanupKind::Duplicate, t!("view.advisor.cleanup.duplicate", other = other)),
        (false, false) => (CleanupKind::Prefix, t!("view.advisor.cleanup.prefix", other = other)),
    }
}

fn being_widened(row: &SearchIndex<'_>, candidates: &[IndexCandidate]) -> bool {
    candidates.iter().any(|candidate| {
        same_table(&candidate.schema, &candidate.table, row.schema, row.table)
            && candidate.widens.as_deref().is_some_and(|name| name.eq_ignore_ascii_case(row.name))
    })
}

fn cleanup(
    row: &SearchIndex<'_>,
    kind: CleanupKind,
    keeper: Option<&SearchIndex<'_>>,
    reason: String,
    sql: Option<AdviceSql>,
    caveats: Vec<String>,
    finding_id: Option<String>,
) -> IndexCleanup {
    IndexCleanup {
        kind,
        schema: row.schema.to_owned(),
        table: row.table.to_owned(),
        index: row.name.to_owned(),
        keys: row.columns.to_vec(),
        other: keeper.map(|kept| kept.name.to_owned()),
        other_keys: keeper.map(|kept| kept.columns.to_vec()).unwrap_or_default(),
        size_bytes: row.size,
        reads: row.reads,
        writes: row.writes,
        reason,
        sql: sql.map(Into::into),
        caveats,
        finding_id,
    }
}
