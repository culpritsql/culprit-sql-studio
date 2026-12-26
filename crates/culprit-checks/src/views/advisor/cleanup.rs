//! The advisor presents one cleanup per covered, overlapping, unused or invalid index.
//! Catalog decisions and reversible SQL are shared with the diagnoses that supply the links.
use super::same_table;
use crate::index_changes::{IndexChange, IndexChanges};
use crate::indexes::catalog::{CatalogReview, IndexFinding, SearchIndex};
use culprit_check_kit::{counter_period::CounterPeriod, index_findings::links::CatalogLinks};
use culprit_model::catalog::TableStat;
use culprit_model::reports::advice::{CleanupKind, IndexCandidate, IndexCleanup};
use culprit_model::{AdviceSql, IndexState, ServerInfo, format, t};
use std::collections::HashSet;

pub fn index_cleanups<'a>(
    catalog: &CatalogReview<'_>,
    server: &ServerInfo,
    since: &str,
    candidates: &[IndexCandidate],
    changes: Option<&IndexChanges<'_>>,
    table: impl Fn(&SearchIndex<'_>) -> Option<&'a TableStat>,
    links: &CatalogLinks<'_>,
) -> Vec<IndexCleanup> {
    let profile = catalog.profile;
    let Ok(server) = profile.server_policy(server) else { return Vec::new() };
    let table_kind = |row: &SearchIndex<'_>| table(row).and_then(|table| table.kind.as_deref());
    let hide = |row: &SearchIndex<'_>| row.reversible_cleanup(profile, server, table_kind(row));
    let unread_since = catalog.usage.say(since);
    // Beside the reason, because some readers get no caveats.
    let look_elsewhere =
        |reason: String| [reason].into_iter().chain(catalog.usage.elsewhere(1)).collect::<Vec<_>>().join(" ");
    let own_period =
        |row: &SearchIndex<'_>| CounterPeriod::of_index(row.index, catalog.taken_at, catalog.usage.watched_days);
    let drop_sql = |row: &SearchIndex<'_>| row.drop_sql(profile, table_kind(row));
    let mut cleanups = Vec::new();
    let mut listed = HashSet::new();
    for &(position, keeper) in catalog.covered() {
        let row = &catalog.rows[position];
        let other = &catalog.rows[keeper];
        let exact = row.same_keys(other);
        // An unread keeper makes a reversible first step important. It cannot establish
        // the read history of a younger index or one without measured counters.
        let keeper_unused = catalog.usage.proves_unused(other.index, catalog.taken_at);
        let both_unused = keeper_unused && catalog.usage.proves_unused(row.index, catalog.taken_at);
        let own = own_period(row).map(CounterPeriod::say);
        let (kind, reason) =
            covered_reason(exact, both_unused, own.as_deref().unwrap_or(since), other.index.name.as_str());
        let caveats = if kind == CleanupKind::Prefix {
            vec![t!("view.advisor.cleanup.prefix_caveat", index = row.index.name.as_str())]
        } else {
            Vec::new()
        };
        cleanups.push(cleanup(
            row,
            kind,
            Some(other),
            reason,
            if keeper_unused { hide(row).sql } else { drop_sql(row) },
            caveats,
            IndexFinding::Duplicate.link(links, row.index).map(culprit_model::FindingId::into_string),
        ));
        listed.insert(row.identity());
    }
    for (position, keeper) in catalog.overlapping() {
        let row = &catalog.rows[position];
        let other = &catalog.rows[keeper];
        let reason = t!(
            "view.advisor.cleanup.overlap",
            reads = format::count(row.index.reads.unwrap_or(0.0)),
            scope = catalog.usage.place(),
            other = other.index.name.as_str(),
            other_reads = format::count(other.index.reads.unwrap_or(0.0)),
            key = row.keys().next().unwrap_or_default()
        );
        cleanups.push(cleanup(
            row,
            CleanupKind::Overlap,
            Some(other),
            look_elsewhere(reason),
            catalog.usage.allow(hide(row)).sql,
            vec![t!("view.advisor.cleanup.overlap_caveat", index = row.index.name.as_str())],
            IndexFinding::Overlapping.link(links, row.index).map(culprit_model::FindingId::into_string),
        ));
        listed.insert(row.identity());
    }
    for position in catalog.unused() {
        let row = &catalog.rows[position];
        if listed.contains(&row.identity()) {
            continue;
        }
        let table_name = format!("{}.{}", row.index.schema.as_str(), row.index.table.as_str());
        let own = own_period(row).map(|period| catalog.usage.say(&period.say()));
        let unread_since = own.as_ref().unwrap_or(&unread_since);
        let reason = match row.index.writes.filter(|writes| *writes > 0.0) {
            Some(writes) => t!(
                "view.advisor.cleanup.unused_maintained",
                since = unread_since,
                writes = format::count(writes),
                table = &table_name
            ),
            None => t!("view.advisor.cleanup.unused", since = unread_since, table = &table_name),
        };
        let backs = catalog
            .backing_foreign_key(position)
            .map(|fk| t!("view.advisor.cleanup.foreign_key_caveat", key = &fk.name));
        cleanups.push(cleanup(
            row,
            CleanupKind::Unused,
            None,
            look_elsewhere(reason),
            catalog.usage.allow(hide(row)).sql,
            backs.into_iter().collect(),
            IndexFinding::Unused.link(links, row.index).map(culprit_model::FindingId::into_string),
        ));
    }
    if catalog.usage.covers_week() && profile.inactive_index_state(server) == IndexState::Invalid {
        for row in &catalog.rows {
            if !row.index.is_disabled
                || row.index.may_be_building()
                || row.index.is_primary_key
                || row.index.partition_of.is_some()
                || listed.contains(&row.identity())
                || being_widened(row, candidates)
            {
                continue;
            }
            let reason = if row.index.maintained != Some(false) {
                let table_name = format!("{}.{}", row.index.schema.as_str(), row.index.table.as_str());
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
                IndexFinding::Invalid.link(links, row.index).map(culprit_model::FindingId::into_string),
            ));
        }
    }
    for (row, cleanup) in &mut cleanups {
        if let Some(changes) = changes.filter(|_| cleanup.sql.is_some()) {
            let reason = std::mem::take(&mut cleanup.reason).to_string();
            cleanup.reason = changes.beside(reason, &IndexChange::Existing(vec![row.index]), table(row)).into();
        }
    }
    let mut cleanups: Vec<_> = cleanups.into_iter().map(|(_, cleanup)| cleanup).collect();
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
        same_table(&candidate.schema, &candidate.table, row.index.schema.as_str(), row.index.table.as_str())
            && candidate.widens.as_deref().is_some_and(|name| name.eq_ignore_ascii_case(row.index.name.as_str()))
    })
}

fn cleanup<'r>(
    row: &'r SearchIndex<'r>,
    kind: CleanupKind,
    keeper: Option<&SearchIndex<'_>>,
    reason: String,
    sql: Option<AdviceSql>,
    caveats: Vec<String>,
    finding_id: Option<String>,
) -> (&'r SearchIndex<'r>, IndexCleanup) {
    let entry = IndexCleanup {
        kind,
        schema: row.index.schema.clone(),
        table: row.index.table.clone(),
        index: row.index.name.clone(),
        keys: row.index.columns.clone(),
        other: keeper.map(|kept| kept.index.name.clone()),
        other_keys: keeper.map(|kept| kept.index.columns.clone()).unwrap_or_default(),
        size_bytes: row.index.size_bytes,
        reads: row.index.reads,
        writes: row.index.writes,
        reason: reason.into(),
        sql: sql.map(Into::into),
        caveats: caveats.into_iter().map(Into::into).collect(),
        finding_id,
    };
    (row, entry)
}
