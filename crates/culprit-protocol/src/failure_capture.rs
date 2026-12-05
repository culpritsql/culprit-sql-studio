//! Source and clock qualification shared by recorded native failure batches.

use std::collections::BTreeSet;

use chrono::DateTime;
use culprit_model::{
    EngineId, SharedResourceIdentity, SharedResourceKind, ids::valid_evidence_key,
    plan::MAX_NATIVE_FAILURE_OBSERVATIONS,
};

/// Acquisition bounds qualify collection of the batch. Event times may precede the read.
pub struct NativeFailureWindow<'a> {
    pub source: &'a str,
    pub observed_from: &'a str,
    pub observed_until: &'a str,
    pub resource: Option<&'a SharedResourceIdentity>,
}

impl NativeFailureWindow<'_> {
    pub fn accepts<Row>(&self, engine: EngineId, rows: &[Row], valid_position: impl Fn(&Row) -> Option<u32>) -> bool {
        if !valid_evidence_key(self.source) || !self.has_utc_bounds() || rows.len() > MAX_NATIVE_FAILURE_OBSERVATIONS {
            return false;
        }
        let mut positions = BTreeSet::new();
        self.resource.is_none_or(|resource| {
            resource.is_valid() && resource.kind == SharedResourceKind::Instance && resource.engine == engine
        }) && rows.iter().all(|row| {
            valid_position(row).is_some_and(|position| {
                (position as usize) < MAX_NATIVE_FAILURE_OBSERVATIONS && positions.insert(position)
            })
        })
    }

    fn has_utc_bounds(&self) -> bool {
        const MAX_CLOCK_BYTES: usize = 64;
        self.observed_from.len() <= MAX_CLOCK_BYTES
            && self.observed_until.len() <= MAX_CLOCK_BYTES
            && matches!((DateTime::parse_from_rfc3339(self.observed_from), DateTime::parse_from_rfc3339(self.observed_until)),
                (Ok(from), Ok(until)) if from <= until && from.offset().local_minus_utc() == 0 && until.offset().local_minus_utc() == 0)
    }
}
