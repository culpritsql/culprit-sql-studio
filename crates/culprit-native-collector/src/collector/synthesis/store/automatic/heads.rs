//! One bounded retained-context metadata and pin owner. A hint never replaces canonical EOF verification.

use super::*;
use crate::collector::outbox::records::heads as stored;
pub(super) use crate::collector::outbox::records::heads::dropped;
use crate::collector::outbox::repository::{CaptureTx, JournalRead};
use crate::collector::synthesis::MAX_SYNTHESIS_RETAINED_VERSIONS;
use culprit_model::locate_error;
use culprit_model::{time::ObservationBounds, valid_digest};
use culprit_protocol::DiagnosticCaptureRef;
use culprit_protocol::replication_pressure::REPLICATION_PRESSURE_CAPTURE_COUNT;

pub(super) struct Hint {
    pub capture: DiagnosticCaptureRef,
    pub source: CollectionDescription,
    pub from: String,
    pub until: String,
    pub family: String,
}
impl Hint {
    pub fn matches(&self, capture: &SynthesisCapture) -> bool {
        self.capture == *capture.original()
            && self.source == *capture.source()
            && self.from == capture.collected_from()
            && self.until == capture.collected_until()
    }

    pub fn same_catalog(&self, other: &Self) -> bool {
        self.family == other.family
            && self.source.target == other.source.target
            && self.source.partition == other.source.partition
    }
}
pub(super) fn retain(
    tx: &CaptureTx<'_>,
    original: &DiagnosticCaptureRef,
    source: &CollectionDescription,
    scope: &str,
    family: &str,
    from: &str,
    until: &str,
) -> Result<()> {
    if !original.is_valid()
        || source.captured_range()?.scope_id != original.source_scope_id
        || ObservationBounds::new(from, until).is_none()
        || !valid_digest(scope)
        || !valid_digest(family)
    {
        return Err(locate_error!(integrity()));
    }
    let goes_first = catalog::holds_statements(source);
    let family_limit = if goes_first {
        1
    } else if points::replication::series(source)?.is_some() {
        REPLICATION_PRESSURE_CAPTURE_COUNT
    } else if points::is_statement_counter(source) {
        points::STATEMENT_COMPARISON_CAPTURES
    } else {
        MAX_SYNTHESIS_RETAINED_VERSIONS
    };
    stored::retain(
        tx,
        stored::ContextHead {
            capture: original.clone(),
            source: capture_journal::encode(source)?,
            from: from.into(),
            until: until.into(),
            family: family.into(),
            goes_first,
        },
        scope,
        family_limit,
    )
}

pub(super) fn select(conn: &JournalRead<'_>, scope: &str) -> Result<Vec<Hint>> {
    stored::select(conn, scope)?
        .into_iter()
        .map(|stored::ContextHead { capture, source, from, until, family, goes_first: _ }| {
            let source: CollectionDescription = capture_journal::decode(&source)?;
            if !capture.is_valid()
                || source.captured_range()?.scope_id != capture.source_scope_id
                || ObservationBounds::new(&from, &until).is_none()
                || !valid_digest(&family)
            {
                return Err(locate_error!(integrity()));
            }
            Ok(Hint { capture, source, from, until, family })
        })
        .collect()
}
