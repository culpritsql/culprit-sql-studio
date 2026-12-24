//! What the schema view says under each index and about each foreign key, from the predicates the index checks use, so
//! the app states the checks' evidence instead of judging the counters itself (`Summary::index_notes`,
//! `Summary::foreign_key_indexes`).

use super::catalog::{CatalogReview, IndexFinding, too_new};
use culprit_check_kit::counter_period::CounterPeriod;
use culprit_model::catalog::ForeignKey;
use culprit_model::finding::{ForeignKeyIndex, IndexNote};
use culprit_model::i18n::{self, Arg, CatalogKey};
use culprit_model::{FindingId, IndexState, Severity, format, t};
use std::collections::HashMap;

/// Keep catalog order, including disabled rows and secondary coverage notes. Both the
/// schema and advisor use the same catalog decisions as the diagnoses. A note is as severe as the finding it opens, and
/// low without one.
pub fn index_notes(
    catalog: &CatalogReview<'_>,
    since: &str,
    required_foreign_key_note: Option<CatalogKey<'static>>,
    findings: &[impl crate::refine::RefinableFinding],
) -> Vec<IndexNote> {
    let links = super::catalog::finding_links(findings);
    let severities: HashMap<_, _> =
        findings.iter().map(|finding| (&finding.finding().id, finding.finding().severity)).collect();
    let mut unused = vec![false; catalog.rows.len()];
    for position in catalog.unused() {
        unused[position] = true;
    }
    let mut covered = vec![None; catalog.rows.len()];
    for &(position, keeper) in catalog.covered() {
        covered[position] = Some(&catalog.rows[keeper]);
    }
    let mut out = Vec::new();
    for (position, row) in catalog.rows.iter().enumerate() {
        let mut note = |text: String, finding: Option<FindingId>| {
            out.push(IndexNote {
                schema: row.index.schema.clone(),
                table: row.index.table.clone(),
                index: row.index.name.clone(),
                tone: finding.as_ref().and_then(|id| severities.get(id)).copied().unwrap_or(Severity::Low),
                text,
                finding,
            });
        };
        if row.index.is_disabled {
            note(disabled(row.index.state, row.index.maintained), IndexFinding::Invalid.link(&links, row.index));
        } else if row.index.reads == Some(0.0)
            && !row.index.is_primary_key
            && row.index.partition_of.is_none()
            && let Some(text) = unread(
                catalog,
                position,
                since,
                required_foreign_key_note,
                unused[position],
                covered[position].is_some(),
            )
        {
            let finding = if unused[position] { IndexFinding::Unused.link(&links, row.index) } else { None };
            note(text, finding);
        }
        if let Some(other) = covered[position] {
            let text = if row.same_keys(other) {
                t!("view.index_notes.same_keys", other = other.index.name.as_str())
            } else {
                t!("view.index_notes.covered", other = other.index.name.as_str())
            };
            note(text, IndexFinding::Duplicate.link(&links, row.index));
        }
    }
    out
}

/// What a disabled index is to the optimizer and to writes.
fn disabled(state: Option<IndexState>, maintained: Option<bool>) -> String {
    match state {
        Some(IndexState::Invisible) => t!("view.index_notes.invisible"),
        Some(IndexState::Ignored) => t!("view.index_notes.ignored"),
        Some(IndexState::Invalid) => match maintained {
            None => t!("view.index_notes.invalid"),
            Some(true) => t!("view.index_notes.invalid_maintained"),
            Some(false) => t!("view.index_notes.invalid_not_maintained"),
        },
        _ => t!("view.index_notes.disabled"),
    }
}

/// What no reads says about an index: unused exactly where the unused-index check says so (with the foreign key it
/// also backs, as that finding's caveat does); otherwise why not: it serves a foreign key or uniqueness, it may be new,
/// the counters haven't run a week, it holds the rows, it costs too little or its size is unknown. Nothing when a
/// wider index covers it, or when it replaces another: the note at the one to drop says what to do.
fn unread(
    catalog: &CatalogReview<'_>,
    position: usize,
    since: &str,
    required_foreign_key_note: Option<CatalogKey<'static>>,
    unused: bool,
    covered: bool,
) -> Option<String> {
    if catalog.usage.scope.is_none() {
        return Some(t!("view.index_notes.incomplete_read_members"));
    }
    let row = &catalog.rows[position];
    let own = CounterPeriod::of_index(row.index, catalog.taken_at, catalog.usage.watched_days);
    let since = catalog.usage.say(&own.map_or_else(|| since.to_owned(), CounterPeriod::say));
    let backing = catalog.backing_foreign_key(position);
    if unused {
        return Some(match backing {
            Some(fk) => t!(
                "view.index_notes.unused_foreign_key",
                since = since,
                table = row.index.table.as_str(),
                key = &fk.name,
                parent = &fk.ref_table
            ),
            None => t!("view.index_notes.unused", since = since, table = row.index.table.as_str()),
        });
    }
    if let Some(fk) = backing {
        return Some(match required_foreign_key_note {
            Some(note_key) => {
                i18n::t(note_key, &[("since", Arg::Text(since.to_owned())), ("key", Arg::Text(fk.name.clone()))])
            }
            None => t!(
                "view.index_notes.foreign_key_scan",
                since = since,
                key = &fk.name,
                parent = &fk.ref_table,
                table = row.index.table.as_str()
            ),
        });
    }
    if row.index.is_unique {
        return Some(t!("view.index_notes.unique", since = since));
    }
    if row.index.is_exclusion {
        return Some(t!("view.index_notes.exclusion", since = since));
    }
    if covered || catalog.usage.unread(row.index, catalog.taken_at) {
        return None;
    }
    // The date of all counters says nothing about the age of one index.
    let all_restarted = own.is_none()
        && row.index.created_at_latest == row.index.counters_since
        && !catalog.profile.per_node_index_usage_resets();
    Some(if too_new(row.index, catalog.taken_at) && !all_restarted {
        match row.index.created_at_latest.as_deref().map(|c| format::friendly_date(c, catalog.taken_at)) {
            Some(date) => t!("view.index_notes.new_since", date = date),
            None => t!("view.index_notes.new"),
        }
    } else if !catalog.usage.covers_week() {
        if catalog.usage.watched_days.is_some() {
            t!("view.index_notes.too_soon", since = since)
        } else {
            t!("view.index_notes.unknown_period")
        }
    } else if row.index.is_clustered {
        t!("view.index_notes.clustered", since = since)
    } else if let Some(size) = row.index.size_bytes {
        t!("view.index_notes.small", since = since, size = format::bytes(size))
    } else {
        t!("view.index_notes.unsized", since = since)
    })
}

/// The period the index usage counters cover, as the notes say it; empty when the scan read no index usage.
pub fn index_counting(has_any_usage: bool, since: impl FnOnce() -> String) -> String {
    if !has_any_usage {
        return String::new();
    }
    since()
}

/// Whether an index can serve each foreign key, as the unindexed-foreign-key check decides it; unknown where the
/// catalog of the key's table can't establish absence.
pub fn foreign_key_indexes(
    foreign_keys: &[ForeignKey],
    is_indexed: impl Fn(&ForeignKey) -> bool,
    catalog_complete: impl Fn(&ForeignKey) -> bool,
) -> Vec<ForeignKeyIndex> {
    foreign_keys
        .iter()
        .map(|fk| ForeignKeyIndex {
            schema: fk.schema.clone(),
            table: fk.table.clone(),
            name: fk.name.clone(),
            indexed: if is_indexed(fk) {
                Some(true)
            } else if catalog_complete(fk) {
                Some(false)
            } else {
                None
            },
        })
        .collect()
}

#[cfg(test)]
mod tests;
