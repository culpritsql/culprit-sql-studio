//! Compare complete supplied selections. A newly observed context is not a cache creation or a harmful variant.
use culprit_model::{UtcInstant, locate_error};

use super::{
    CacheEntryContextDifference, CacheEntryMemoryReport, CacheEntryPopulation, CacheEntryPopulationComparison,
    CacheEntryRetainedChange, Entry, Metric, MssqlCacheEntryMemory, Result, SourceOutcome, SourceState, entry_words,
    format, invalid, key, known_keys, same_cache_keys_except, same_native_statement, set_options, t,
};
use crate::plan_cache::runtime::{CachedStatementContext, CachedStatementIdentity};

pub(super) fn compare(
    previous: &CacheEntryPopulation<'_>,
    current: &CacheEntryPopulation<'_>,
    mut report: CacheEntryMemoryReport,
) -> Result<CacheEntryMemoryReport> {
    let before = &previous.entries;
    let after = &current.entries;
    if let Some(reason) = refusal(previous, current) {
        report.limitations.push(reason.words());
        return Ok(report);
    }
    let anchors = retained_entries(before, after)?;
    if anchors.is_empty() {
        report.limitations.push(t!("view.cache_entry_memory.comparison.unavailable_anchor"));
        return Ok(report);
    }
    let bytes_before = selected_bytes(before)?;
    let bytes_after = selected_bytes(after)?;
    let mut limitations =
        vec![t!("view.cache_entry_memory.comparison.limit.selected"), t!("view.cache_entry_memory.limit.lookups")];
    if before.iter().any(|(_, entry)| !known_keys(entry)) || after.iter().any(|(_, entry)| !known_keys(entry)) {
        limitations.push(t!("view.cache_entry_memory.limit.keys"));
    }
    let additional_contexts = additional_contexts(before, after, &anchors);
    let retained_entries = anchors.into_iter().map(render_retained).collect();
    report.comparison = Some(Box::new(CacheEntryPopulationComparison {
        title: t!("view.cache_entry_memory.comparison.title"),
        summary: t!(
            "view.cache_entry_memory.comparison.summary",
            before_entries = format::digits(before.len().to_string()),
            after_entries = format::digits(after.len().to_string()),
            before_bytes = format::digits(bytes_before.clone()),
            after_bytes = format::digits(bytes_after.clone())
        ),
        entries_before: before.len() as u32,
        entries_after: after.len() as u32,
        bytes_before,
        bytes_after,
        limitations,
        retained_entries,
        additional_contexts,
    }));
    Ok(report)
}

enum Refusal {
    Incomplete,
    Source,
    Scope,
    Order,
}

impl Refusal {
    fn words(self) -> String {
        match self {
            Self::Incomplete => t!("view.cache_entry_memory.comparison.unavailable_read"),
            Self::Source => t!("view.cache_entry_memory.comparison.unavailable_source"),
            Self::Scope => t!("view.cache_entry_memory.comparison.unavailable_scope"),
            Self::Order => t!("view.cache_entry_memory.comparison.unavailable_order"),
        }
    }
}

fn refusal(previous: &CacheEntryPopulation<'_>, current: &CacheEntryPopulation<'_>) -> Option<Refusal> {
    if !previous.read_complete || !current.read_complete {
        return Some(Refusal::Incomplete);
    }
    let readable = |source: Option<&SourceOutcome>| {
        source.is_some_and(|source| {
            matches!(source.state, SourceState::Collected | SourceState::Partial | SourceState::Empty)
        })
    };
    if !readable(previous.source.as_ref())
        || !readable(current.source.as_ref())
        || previous.source.as_ref().map(|source| &source.source) != current.source.as_ref().map(|source| &source.source)
    {
        return Some(Refusal::Source);
    }
    let (before, after) = (&previous.context, &current.context);
    if !after.matches_earlier_scope(before) {
        return Some(Refusal::Scope);
    }
    let ordered = matches!(
        (UtcInstant::parse(&before.observed_until), UtcInstant::parse(&after.observed_until)),
        (Ok(before), Ok(after)) if before < after
    );
    if !ordered {
        return Some(Refusal::Order);
    }
    None
}

struct Retained<'a> {
    before: Entry<'a>,
    after: Entry<'a>,
    before_bytes: u64,
    after_bytes: u64,
    lookup_delta: u64,
}

fn retained_entries<'a>(before: &[Entry<'a>], after: &[Entry<'a>]) -> Result<Vec<Retained<'a>>> {
    let mut entries = Vec::new();
    for previous in before {
        let Some(current) = after.iter().find(|current| same_incarnation(previous.1, current.1)) else { continue };
        if !same_cache_keys_except(previous.1, current.1, None) {
            continue;
        }
        let Some(lookup_delta) = current.1.lookup_count.get().checked_sub(previous.1.lookup_count.get()) else {
            continue;
        };
        entries.push(Retained {
            before: *previous,
            after: *current,
            before_bytes: previous.1.size_bytes.get(),
            after_bytes: current.1.size_bytes.get(),
            lookup_delta,
        });
    }
    Ok(entries)
}

fn same_incarnation(left: &MssqlCacheEntryMemory, right: &MssqlCacheEntryMemory) -> bool {
    left.plan_handle.is_same(&right.plan_handle)
        && left.sql_handle.is_same(&right.sql_handle)
        && left.cache_object_type == right.cache_object_type
        && left.object_type == right.object_type
        && set_options::same_original_selection(left, right)
        && left.statements.iter().all(|left| {
            left.statement.is_available()
                && right
                    .statements
                    .iter()
                    .any(|right| right.statement == left.statement && same_context(&left.context, &right.context))
        })
}

/// The number of a statement counts the ones before it in its read that look like it. It changes when one of those leaves
/// the cache.
fn same_context(left: &CachedStatementContext, right: &CachedStatementContext) -> bool {
    let identity = CachedStatementIdentity { twin: left.identity.twin, ..right.identity.clone() };
    *left == CachedStatementContext { identity, ..right.clone() }
}

fn selected_bytes(entries: &[Entry<'_>]) -> Result<String> {
    entries
        .iter()
        .try_fold(0u128, |sum, (_, entry)| {
            sum.checked_add(u128::from(entry.size_bytes.get())).ok_or_else(|| locate_error!(invalid()))
        })
        .map(|bytes| bytes.to_string())
}

fn additional_contexts(
    before: &[Entry<'_>],
    after: &[Entry<'_>],
    anchors: &[Retained<'_>],
) -> Vec<CacheEntryContextDifference> {
    (1..)
        .zip(after)
        .filter_map(|(number, (current_key, current))| {
            if before.iter().any(|(_, previous)| {
                same_incarnation(previous, current)
                    || same_native_statement(previous, current)
                        && (!known_keys(previous)
                            || !set_options::same_original_selection(previous, current)
                            || same_cache_keys_except(previous, current, None))
            }) {
                return None;
            }
            // The reader sees both entries in the list of the later read, with its sizes.
            let (anchor, difference) = anchors.iter().find_map(|anchor| {
                if !set_options::same_original_selection(anchor.after.1, current) {
                    return None;
                }
                set_options::select(anchor.after.1, current).map(|difference| (anchor, difference))
            })?;
            let anchor_number = after.iter().position(|(key, _)| *key == anchor.after.0)? + 1;
            let (explanation, investigation) = difference.render([anchor_number, number]);
            Some(CacheEntryContextDifference {
                left_observation_key: anchor.before.0.to_owned(),
                right_observation_key: (*current_key).to_owned(),
                attributes: vec!["set_options".into()],
                explanation: format!("{} {}", t!("view.cache_entry_memory.comparison.additional"), explanation),
                investigation,
            })
        })
        .collect()
}

fn render_retained(entry: Retained<'_>) -> CacheEntryRetainedChange {
    let Retained { before, after, before_bytes, after_bytes, lookup_delta } = entry;
    CacheEntryRetainedChange {
        baseline_observation_key: before.0.to_owned(),
        observation_key: after.0.to_owned(),
        metrics: vec![
            Metric::said_text(
                key!("view.cache_entry_memory.comparison.metric.byte_change"),
                format::digits((i128::from(after_bytes) - i128::from(before_bytes)).to_string()),
            ),
            Metric::said_text(
                key!("view.cache_entry_memory.comparison.metric.lookup_change"),
                format::digits(lookup_delta.to_string()),
            ),
        ],
        explanation: t!(
            "view.cache_entry_memory.comparison.retained",
            before_bytes = format::digits(before.1.size_bytes.into()),
            after_bytes = format::digits(after.1.size_bytes.into()),
            lookups = format::digits(lookup_delta.to_string())
        ),
        investigation: entry_words(after.1).1,
        verify: t!("view.cache_entry_memory.verify"),
    }
}
