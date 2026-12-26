//! Bound the rule cardinality even when a journal contains forged, well-formed names.
use culprit_model::{
    Error,
    error::{ErrorDiagnostic, NamedRule},
    error_detail::DeliveryProblem,
    locate_error,
};
use culprit_protocol::QuarantineCounts;
use rusqlite::types::ValueRef;
use serde::Deserialize;

const MAX_REPORTED_RULES: usize = 128;
pub const MAX_REPORTED_ENTRIES: usize = 128;

pub fn code_rule(error: &Error) -> Option<NamedRule> {
    error.diagnostic().and_then(ErrorDiagnostic::code_rule)
}

/// The rule under which a capture is quarantined whose copy in the archive is lost. The queue has the only one.
pub const ONLY_COPY: &str = "delivery.archive.only_copy";

pub fn only_copy() -> Option<NamedRule> {
    code_rule(&locate_error!(DeliveryProblem::Integrity.error(), "delivery.archive.only_copy"))
}

/// Whether deleting the capture would delete the last copy. Of the reason only its rule is saved, so this is the one
/// place that decides by it.
pub fn is_only_copy(rule: Option<&NamedRule>) -> bool {
    rule.is_some_and(|rule| rule.as_str() == ONLY_COPY)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_only_copy_is_recognized_by_the_rule_that_it_was_saved_under() {
        assert!(is_only_copy(only_copy().as_ref()));
        let other = code_rule(&locate_error!(DeliveryProblem::Integrity.error(), "delivery.fixture.other"));
        assert!(!is_only_copy(other.as_ref()) && !is_only_copy(None));
    }
}
