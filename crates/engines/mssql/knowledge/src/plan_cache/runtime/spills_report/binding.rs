//! Receipt identity is independent of native row identity. One original must use one kind of
//! position and one owner. Distinct statements cannot occupy the same captured position.

use std::collections::BTreeSet;

use super::{CompletedSpillReference, invalid};
use culprit_model::{Result, locate_error};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};

pub fn original<'a>(
    read_key: &str,
    records: u32,
    positions: impl Iterator<Item = &'a CompletedSpillReference>,
) -> Result<Option<DiagnosticCaptureRef>> {
    let mut capture = None;
    let mut ordinals = BTreeSet::new();
    for (index, position) in positions.enumerate() {
        if !position.is_valid_with(DiagnosticEvidenceRef::is_valid) || index >= records as usize {
            return Err(locate_error!(invalid()));
        }
        match position {
            CompletedSpillReference::Captured { reference } => {
                if index == 0 {
                    capture = Some(reference.capture_ref());
                }
                if !capture.as_ref().is_some_and(|owner| reference.belongs_to(owner))
                    || reference.row_ordinal >= records
                    || !ordinals.insert(reference.row_ordinal)
                {
                    return Err(locate_error!(invalid()));
                }
            }
            CompletedSpillReference::NativeRead { read_key: actual, .. } => {
                if capture.is_some() || actual != read_key {
                    return Err(locate_error!(invalid()));
                }
            }
        }
    }
    Ok(capture)
}
