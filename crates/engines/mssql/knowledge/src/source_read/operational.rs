//! An operational result has one native identity and one retained record at each position.
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeRecordIdentity};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn native_key<'a>(reference: &'a DiagnosticEvidenceRef, expected: &str) -> Option<&'a str> {
    match &reference.native_key {
        NativeRecordIdentity::Operational { source, key } if source == expected => Some(key),
        _ => None,
    }
}

/// Each group is retained in capture order. A task may support several conclusions,
/// but every mention of its position must refer to exactly the same record.
pub(super) fn distinct_rows<'a>(
    capture: &DiagnosticCaptureRef,
    source: &str,
    observed: usize,
    groups: impl IntoIterator<Item = &'a [DiagnosticEvidenceRef]>,
) -> Option<usize> {
    let mut by_position = BTreeMap::new();
    let mut records = BTreeSet::new();
    let mut native_keys = BTreeSet::new();
    for group in groups {
        if !group.windows(2).all(|pair| pair[0].row_ordinal < pair[1].row_ordinal) {
            return None;
        }
        for reference in group {
            if let Some(previous) = by_position.insert(reference.row_ordinal, reference) {
                if previous != reference {
                    return None;
                }
                continue;
            }
            if reference.row_ordinal as usize >= observed
                || !reference.is_valid()
                || reference.capture_ref() != *capture
                || !records.insert(&reference.record_id)
                || !native_keys.insert(native_key(reference, source)?)
            {
                return None;
            }
        }
    }
    Some(by_position.len())
}
