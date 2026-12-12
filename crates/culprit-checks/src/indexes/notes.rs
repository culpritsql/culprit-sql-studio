//! What the schema view says under each index and about each foreign key, from the predicates the index checks use, so
//! the app states the checks' evidence instead of judging the counters itself (`Summary::index_notes`,
//! `Summary::foreign_key_indexes`).

use culprit_model::catalog::ForeignKey;
use culprit_model::finding::{ForeignKeyIndex, IndexNote};
use culprit_model::i18n::{self, Arg, CatalogKey};
use culprit_model::{FindingId, IndexState, Severity, format, t};

/// Borrowed per-index catalog facts required to produce schema-view notes.
pub struct IndexNoteRow<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub name: &'a str,
    pub is_disabled: bool,
    pub is_primary_key: bool,
    pub is_unique: bool,
    pub is_clustered: bool,
    pub is_partition_copy: bool,
    pub reads: Option<f64>,
    pub writes: Option<f64>,
    pub size_bytes: Option<f64>,
    pub state: Option<IndexState>,
    pub maintained: Option<bool>,
    pub created_at_latest: Option<&'a str>,
    pub too_new: bool,
    pub unused: bool,
    pub unused_finding: Option<FindingId>,
    pub covered_by: Option<(&'a str, bool)>,
    pub duplicate_finding: Option<FindingId>,
    pub backs_foreign_key: Option<&'a ForeignKey>,
}

/// Snapshot-wide context shared across all index notes.
pub struct IndexNoteContext<'a> {
    pub taken_at: &'a str,
    pub since: &'a str,
    pub covers_all_read_members: bool,
    /// Engine-declared message key (`since`, `key`) explaining why an unread index backing a foreign
    /// key cannot be dropped when the storage engine requires a backing index.
    pub required_foreign_key_note: Option<CatalogKey<'static>>,
    pub watched_long_enough: bool,
    pub watched_days_known: bool,
}

/// The notes for every index the scan read, in catalog order.
pub fn index_notes(
    rows: &[IndexNoteRow<'_>],
    context: &IndexNoteContext<'_>,
    has_finding: impl Fn(&FindingId) -> bool,
) -> Vec<IndexNote> {
    let finding_id = |id: Option<FindingId>| id.filter(&has_finding);
    let mut out = Vec::new();
    for row in rows {
        let mut note = |tone: Severity, text: String, finding: Option<FindingId>| {
            out.push(IndexNote {
                schema: row.schema.to_owned(),
                table: row.table.to_owned(),
                index: row.name.to_owned(),
                tone,
                text,
                finding,
            });
        };
        if row.is_disabled {
            note(Severity::Medium, disabled(row.state, row.maintained), None);
        } else if row.reads == Some(0.0)
            && !row.is_primary_key
            && !row.is_partition_copy
            && let Some((tone, text, finding)) = unread(row, context)
        {
            note(tone, text, finding_id(finding));
        }
        if let Some((other, same_keys)) = row.covered_by {
            let text = if same_keys {
                t!("view.index_notes.same_keys", other = other)
            } else {
                t!("view.index_notes.covered", other = other)
            };
            note(Severity::Medium, text, finding_id(row.duplicate_finding.clone()));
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
/// wider index covers it: that note says what to do.
fn unread(row: &IndexNoteRow<'_>, context: &IndexNoteContext<'_>) -> Option<(Severity, String, Option<FindingId>)> {
    if !context.covers_all_read_members {
        return Some((Severity::Low, t!("view.index_notes.incomplete_read_members"), None));
    }
    let since = context.since;
    if row.unused {
        let text = match row.backs_foreign_key {
            Some(fk) => t!(
                "view.index_notes.unused_foreign_key",
                since = since,
                table = row.table,
                key = &fk.name,
                parent = &fk.ref_table
            ),
            None => t!("view.index_notes.unused", since = since, table = row.table),
        };
        return Some((Severity::High, text, row.unused_finding.clone()));
    }
    if let Some(fk) = row.backs_foreign_key {
        let text = match context.required_foreign_key_note {
            Some(note_key) => {
                i18n::t(note_key, &[("since", Arg::Text(since.to_owned())), ("key", Arg::Text(fk.name.clone()))])
            }
            None => t!(
                "view.index_notes.foreign_key_scan",
                since = since,
                key = &fk.name,
                parent = &fk.ref_table,
                table = row.table
            ),
        };
        return Some((Severity::Low, text, None));
    }
    if row.is_unique {
        return Some((Severity::Low, t!("view.index_notes.unique", since = since), None));
    }
    if row.covered_by.is_some() {
        return None;
    }
    let text = if row.too_new {
        match row.created_at_latest.map(|c| format::friendly_date(c, context.taken_at)) {
            Some(date) => t!("view.index_notes.new_since", date = date),
            None => t!("view.index_notes.new"),
        }
    } else if !context.watched_long_enough {
        if context.watched_days_known {
            t!("view.index_notes.too_soon", since = since)
        } else {
            t!("view.index_notes.unknown_period")
        }
    } else if row.is_clustered {
        t!("view.index_notes.clustered", since = since)
    } else if let Some(size) = row.size_bytes {
        t!("view.index_notes.small", since = since, size = format::bytes(size))
    } else {
        t!("view.index_notes.unsized", since = since)
    };
    Some((Severity::Low, text, None))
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
