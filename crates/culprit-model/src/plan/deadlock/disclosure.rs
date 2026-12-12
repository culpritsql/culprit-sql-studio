//! Closed spellings for native graph labels and graph-local aliases for process links.

use std::collections::BTreeMap;

use super::{DeadlockProcess, DeadlockResource};
use crate::REDACTED_PLACEHOLDER;

pub fn is_timestamp(value: &str) -> bool {
    crate::redact::is_valid_timestamp(value)
}

fn canonical(raw: &str, known: &'static [&'static str]) -> &'static str {
    if raw.is_empty() {
        return "";
    }
    let trimmed = raw.trim();
    known.iter().copied().find(|candidate| trimmed.eq_ignore_ascii_case(candidate)).unwrap_or(REDACTED_PLACEHOLDER)
}

pub fn source(raw: &str) -> &'static str {
    const ALLOWED: &[&str] = &[
        "system_health",
        "system_health event files",
        "Database-scoped deadlock event session",
        "InnoDB status",
        "pg_stat_database",
        "ring_buffer",
        "event_file",
        "deadlock_history",
        "telemetry",
        "supplied-extended-events-xel",
        "supplied-extended-events-xml",
        "pasted",
    ];
    if raw.is_empty() {
        return "";
    }
    ALLOWED.iter().copied().find(|&known| raw == known).unwrap_or(REDACTED_PLACEHOLDER)
}

pub fn isolation(raw: &str) -> &'static str {
    const ALLOWED: &[&str] = &[
        "read uncommitted",
        "read committed",
        "repeatable read",
        "serializable",
        "snapshot",
        "chaos",
        "unspecified",
        "read_uncommitted",
        "read_committed",
        "repeatable_read",
    ];
    canonical(raw, ALLOWED)
}

pub fn resource_kind(raw: &str) -> &'static str {
    const ALLOWED: &[&str] = &[
        "keylock",
        "pagelock",
        "ridlock",
        "objectlock",
        "hoblock",
        "hobtlock",
        "allocationunitlock",
        "extentlock",
        "databaselock",
        "filelock",
        "metadatalock",
        "applicationlock",
        "exchangeevent",
        "threadpool",
        "resourcewait",
        "memorynode",
        "buildclr",
        "subresource",
        "RECORD",
        "TABLE",
        "auto-inc",
        "relation",
        "extend",
        "frozenid",
        "page",
        "tuple",
        "transaction",
        "transactionid",
        "virtualxid",
        "spectokentuple",
        "object",
        "userlock",
        "advisory",
        "applytransaction",
    ];
    canonical(raw, ALLOWED)
}

pub fn lock_mode(raw: &str) -> &'static str {
    const EXACT: &[&str] = &[
        "S",
        "U",
        "X",
        "IS",
        "IU",
        "IX",
        "SIU",
        "SIX",
        "UIX",
        "Sch-S",
        "Sch-M",
        "BU",
        "RangeS-S",
        "RangeS-U",
        "RangeI-N",
        "RangeI-S",
        "RangeI-U",
        "RangeI-X",
        "RangeX-S",
        "RangeX-U",
        "RangeX-X",
        "NL",
        "Wait",
        "AUTO-INC",
        "AI",
        "AccessShareLock",
        "RowShareLock",
        "RowExclusiveLock",
        "ShareUpdateExclusiveLock",
        "ShareLock",
        "ShareRowExclusiveLock",
        "ExclusiveLock",
        "AccessExclusiveLock",
        "SIReadLock",
        "S (row)",
        "X (row)",
        "IS (row)",
        "IX (row)",
        "AUTO-INC (row)",
        "AI (row)",
        "S (gap)",
        "X (gap)",
        "IS (gap)",
        "IX (gap)",
        "AUTO-INC (gap)",
        "AI (gap)",
        "S (row and gap)",
        "X (row and gap)",
        "IS (row and gap)",
        "IX (row and gap)",
        "AUTO-INC (row and gap)",
        "AI (row and gap)",
        "S (insert intention)",
        "X (insert intention)",
        "IS (insert intention)",
        "IX (insert intention)",
        "AUTO-INC (insert intention)",
        "AI (insert intention)",
    ];
    canonical(raw, EXACT)
}

/// Aliases are assigned from original data before any edge is rewritten. A duplicate process
/// cannot be selected, and a dangling reference can never resolve to a newly assigned alias.
#[derive(Default)]
pub(super) struct Participants {
    processes: BTreeMap<String, Option<String>>,
    sessions: BTreeMap<String, String>,
}

impl Participants {
    pub(super) fn project(processes: &mut [DeadlockProcess], resources: &mut [DeadlockResource]) -> Self {
        let mut labels = Self::default();
        for (index, process) in processes.iter_mut().enumerate() {
            let alias = format!("p{}", index + 1);
            let original = std::mem::replace(&mut process.id, alias.clone());
            if !original.trim().is_empty() {
                labels.processes.entry(original).and_modify(|entry| *entry = None).or_insert(Some(alias));
            }
            if let Some(session) = process.session.take().filter(|id| !id.trim().is_empty()) {
                let next = labels.sessions.len() + 1;
                process.session = Some(labels.sessions.entry(session).or_insert_with(|| format!("s{next}")).clone());
            }
            process.isolation = process.isolation.as_deref().map(|value| isolation(value).into());
            process.wait_mode = process.wait_mode.as_deref().map(|value| lock_mode(value).into());
        }

        let mut unresolved = BTreeMap::new();
        for (index, resource) in resources.iter_mut().enumerate() {
            resource.id = format!("r{}", index + 1);
            resource.kind = resource_kind(&resource.kind).into();
            for edge in resource.holders.iter_mut().chain(&mut resource.waiters) {
                edge.mode = edge.mode.as_deref().map(|value| lock_mode(value).into());
                edge.process = match labels.processes.get(&edge.process) {
                    Some(Some(alias)) => alias.clone(),
                    _ => {
                        let next = unresolved.len() + 1;
                        unresolved
                            .entry(std::mem::take(&mut edge.process))
                            .or_insert_with(|| format!("u{next}"))
                            .clone()
                    }
                };
            }
        }
        labels
    }

    pub(super) fn process(&self, raw: &str) -> String {
        self.processes.get(raw).and_then(Option::as_ref).cloned().unwrap_or_else(|| REDACTED_PLACEHOLDER.into())
    }

    pub(super) fn session(&self, raw: &str) -> String {
        self.sessions.get(raw).cloned().unwrap_or_else(|| REDACTED_PLACEHOLDER.into())
    }
}

/// Product graph IDs are either the native SHA-256 reference or the 16-digit event fingerprint.
pub(super) fn graph_id(raw: &str) -> &str {
    let fingerprint = raw.len() == 16 && raw.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if fingerprint || crate::valid_digest(raw) { raw } else { REDACTED_PLACEHOLDER }
}

fn redacting() -> bool {
    crate::advice_sql::active_presentation_disclosure() == Some(crate::AdviceDisclosure::Redacted)
}

pub(super) fn write_source<S: serde::Serializer>(raw: &str, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(if redacting() { source(raw) } else { raw })
}

pub(super) fn write_timestamp<S: serde::Serializer>(raw: &Option<String>, serializer: S) -> Result<S::Ok, S::Error> {
    use serde::Serialize;
    raw.as_deref().filter(|at| !redacting() || is_timestamp(at)).serialize(serializer)
}

/// Only a provider's known collection sentence can survive a free-form parser appendix.
pub fn collection_note<'a>(note: &'a str, plan: &crate::PlanProfile) -> Option<&'a str> {
    let first = note.lines().next()?;
    (plan.keeps_deadlock_collection_sentence)(first).then_some(first)
}

pub(super) fn write_note<S: serde::Serializer>(raw: &Option<String>, serializer: S) -> Result<S::Ok, S::Error> {
    use serde::Serialize;
    if !redacting() {
        return raw.serialize(serializer);
    }
    let plan = crate::advice_sql::active_presentation().and_then(|target| target.plan);
    raw.as_deref()
        .map(|note| plan.and_then(|plan| collection_note(note, plan)).unwrap_or(REDACTED_PLACEHOLDER))
        .serialize(serializer)
}
