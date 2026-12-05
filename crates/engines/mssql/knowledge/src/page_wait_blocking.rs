//! Select blocking contexts from a qualified original Activity frame.
use culprit_model::NativeActivityIdentity;
use std::collections::BTreeSet;

/// Leave space for the original, peak, latest, result, admission and owner receipts in one revision.
pub const MAX_PAGE_WAIT_BLOCKING_CONTEXTS: usize = 64;

pub enum ReportedOwner {
    Session(NativeActivityIdentity),
    MissingGeneration,
    Unavailable,
}

#[derive(PartialEq, Eq)]
pub enum ContextIssue {
    WaitOwnerUnavailable,
    OwnerGenerationUnavailable,
    OwnerContextUnavailable,
    SelfReference,
    MultipleOwnerContexts,
    ContextsLimited,
}

pub struct BlockingContexts<Row> {
    pub rows: Vec<Row>,
    pub count: u32,
    pub issues: Vec<ContextIssue>,
}

pub fn select_contexts<Row>(
    waiter: &NativeActivityIdentity,
    owners: impl Iterator<Item = ReportedOwner>,
    mut session_rows: impl FnMut(&NativeActivityIdentity) -> Vec<Row>,
    is_request: impl Fn(&Row) -> bool,
) -> BlockingContexts<Row> {
    let mut contexts = BlockingContexts { rows: Vec::new(), count: 0, issues: Vec::new() };
    let mut sessions = BTreeSet::new();
    let mut owners = owners.peekable();
    if owners.peek().is_none() {
        contexts.issue(ContextIssue::WaitOwnerUnavailable);
    }
    for owner in owners {
        match owner {
            ReportedOwner::Session(session) => {
                sessions.insert(session);
            }
            ReportedOwner::MissingGeneration => contexts.issue(ContextIssue::OwnerGenerationUnavailable),
            ReportedOwner::Unavailable => contexts.issue(ContextIssue::WaitOwnerUnavailable),
        }
    }
    for session in sessions {
        if &session == waiter {
            contexts.issue(ContextIssue::SelfReference);
            continue;
        }
        let rows = session_rows(&session);
        if rows.is_empty() {
            contexts.issue(ContextIssue::OwnerContextUnavailable);
        }
        if rows.iter().filter(|row| is_request(row)).count() > 1 {
            contexts.issue(ContextIssue::MultipleOwnerContexts);
        }
        contexts.count += rows.len() as u32;
        if contexts.count as usize <= MAX_PAGE_WAIT_BLOCKING_CONTEXTS {
            contexts.rows.extend(rows);
        }
    }
    if contexts.count as usize > MAX_PAGE_WAIT_BLOCKING_CONTEXTS {
        contexts.rows.clear();
        contexts.issue(ContextIssue::ContextsLimited);
    }
    contexts
}

impl<Row> BlockingContexts<Row> {
    fn issue(&mut self, issue: ContextIssue) {
        if !self.issues.contains(&issue) {
            self.issues.push(issue);
        }
    }
}
