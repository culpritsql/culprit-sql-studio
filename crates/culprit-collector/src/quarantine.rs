//! Bound the rule cardinality even when a journal contains forged, well-formed names.
use culprit_model::{
    Error,
    error::{ErrorDiagnostic, NamedRule},
};
use culprit_protocol::QuarantineCounts;
use rusqlite::types::ValueRef;
use serde::Deserialize;

const MAX_REPORTED_RULES: usize = 128;
pub const MAX_REPORTED_ENTRIES: usize = 128;

pub fn code_rule(error: &Error) -> Option<NamedRule> {
    error.diagnostic().and_then(ErrorDiagnostic::code_rule)
}

pub fn read_rule(value: ValueRef<'_>) -> Option<NamedRule> {
    let ValueRef::Text(bytes) = value else { return None };
    let text = std::str::from_utf8(bytes).ok()?;
    NamedRule::deserialize(serde::de::value::BorrowedStrDeserializer::<serde::de::value::Error>::new(text)).ok()
}

pub fn count_rule(counts: &mut QuarantineCounts, rule: Option<NamedRule>) {
    let count = match rule {
        Some(rule) => {
            let at_limit = counts.by_rule.len() >= MAX_REPORTED_RULES;
            match counts.by_rule.entry(rule) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(_) if at_limit => &mut counts.overflow,
                std::collections::btree_map::Entry::Vacant(entry) => entry.insert(0),
            }
        }
        None => &mut counts.unknown,
    };
    *count += 1;
}
