//! One bounded retained-context metadata and pin owner. A hint never replaces canonical EOF verification.

use super::{refused::unreadable, *};
use crate::collector::outbox::records::heads as stored;
use crate::collector::outbox::records::heads::Versions;
pub(super) use crate::collector::outbox::records::heads::{dropped, keep_for_incidents};
use crate::collector::outbox::repository::{CaptureTx, JournalRead};
use crate::collector::synthesis::MAX_SYNTHESIS_RETAINED_VERSIONS;
use culprit_core::asks_for_machines;
use culprit_evidence::original_projection::{references::RefusedOriginal, usable};
use culprit_model::locate_error;
use culprit_model::{error::ReadInterval, time::ObservationBounds, valid_digest};
use culprit_protocol::DiagnosticCaptureRef;
use culprit_protocol::replication_pressure::REPLICATION_PRESSURE_CAPTURE_COUNT;
use std::collections::BTreeSet;

pub(super) struct Hint {
    pub capture: DiagnosticCaptureRef,
    pub source: CollectionDescription,
    pub from: String,
    pub until: String,
    pub family: String,
    /// Nobody can use an entry of its kind that was saved between this one and the capture that the list was read for. A
    /// comparison must not go past that one, because nobody knows what happened there.
    pub is_behind_a_gap: bool,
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
    let versions = if goes_first {
        Versions::Newest(1)
    } else if points::replication::series(source)?.is_some() {
        Versions::Compared(REPLICATION_PRESSURE_CAPTURE_COUNT)
    } else if points::is_statement_counter(source) {
        Versions::Compared(points::STATEMENT_COMPARISON_CAPTURES)
    } else if asks_for_machines(source) {
        // An analysis asks for the one closest to its incident, and `keep_for_incidents` keeps that.
        Versions::Newest(MAX_SYNTHESIS_RETAINED_VERSIONS)
    } else {
        Versions::Compared(MAX_SYNTHESIS_RETAINED_VERSIONS)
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
            server: points::storage::server(source)?,
        },
        scope,
        versions,
    )
}

/// What one list has beside a capture, the newest entry first, as whoever asked for it reads each entry.
pub(super) struct Listed<Entry> {
    pub entries: Vec<Entry>,
    pub broken: Vec<BrokenHint>,
}

/// An entry that can't be right. Nobody knows what its capture would have said, and the others stay.
pub(super) struct BrokenHint {
    pub refused: RefusedOriginal,
    /// When its capture was collected and of which kind it is, as far as the list says so.
    pub collected: ReadInterval,
    pub family: String,
    /// Saved after the capture that the list was read for.
    pub is_newer: bool,
}

/// `read` decides whether an entry can stand in this list. An error of the queue itself says nothing about any entry, so only
/// that one ends the selection.
pub(super) fn select<Entry>(
    conn: &JournalRead<'_>,
    scope: &str,
    beside: &DiagnosticCaptureRef,
    read: impl Fn(Hint) -> Result<Entry>,
) -> Result<Listed<Entry>> {
    read_all(stored::select(conn, scope)?, beside, read)
}

/// The same for what one server counted, in all its databases.
pub(super) fn of_server(
    conn: &JournalRead<'_>,
    server: &str,
    beside: &DiagnosticCaptureRef,
    read: impl Fn(Hint) -> Result<Hint>,
) -> Result<Listed<Hint>> {
    read_all(stored::of_server(conn, server)?, beside, read)
}

fn read_all<Entry>(
    heads: Vec<stored::ContextHead>,
    beside: &DiagnosticCaptureRef,
    read: impl Fn(Hint) -> Result<Entry>,
) -> Result<Listed<Entry>> {
    let mut listed = Listed { entries: Vec::new(), broken: Vec::new() };
    let mut gaps = BTreeSet::new();
    let others = heads.into_iter().filter(|head| head.capture.capture != beside.capture);
    for head in others {
        let (capture, family) = (head.capture.clone(), head.family.clone());
        let is_newer = stored::is_newer(&capture, beside).is_ok_and(|is_newer| is_newer);
        let collected = ReadInterval { from: head.from.clone(), until: head.until.clone() };
        match usable(hint(head, gaps.contains(&family)).and_then(&read))? {
            Ok(entry) => listed.entries.push(entry),
            Err(why) => {
                // What is newer than the capture doesn't stand between it and an older one.
                if !is_newer {
                    gaps.insert(family.clone());
                }
                listed.broken.push(BrokenHint { refused: unreadable(capture, why), collected, family, is_newer });
            }
        }
    }
    Ok(listed)
}

fn hint(head: stored::ContextHead, is_behind_a_gap: bool) -> Result<Hint> {
    let stored::ContextHead { capture, source, from, until, family, goes_first: _, server: _ } = head;
    let source: CollectionDescription = capture_journal::decode(&source)?;
    if source.captured_range()?.scope_id != capture.source_scope_id
        || ObservationBounds::new(&from, &until).is_none()
        || !valid_digest(&family)
    {
        return Err(locate_error!(integrity()));
    }
    Ok(Hint { capture, source, from, until, family, is_behind_a_gap })
}
