//! What a request or one of its tasks waits for when it's a page.
use super::{MssqlDiagnosticSignal as Signal, shortages::NO_REQUEST_SURVIVES};
use culprit_check_kit::{
    incident_limit::{Extent, IncidentLimit, WaitLimit},
    own_signals::{GeneralQuestion, SeenWait, SignalKind, SignalName, SignalWords, Unanswered},
};
use culprit_model::wait_resources::{ObservedWaitResource, WaitResourceKind};
use culprit_protocol::{
    blocking::Contended,
    diagnostic_revision::TroubleOf,
    recipes::{Asks, First, Opener},
};
use std::borrow::Cow;

pub const PAGE_WAIT: SignalKind<Signal> = SignalKind {
    of: TroubleOf::Database,
    opened_by: crate::questions::POLLS,
    asks: Asks::Reads(&[
        "mssql.focused-page-wait",
        "mssql.focused-shared-tempdb-page-wait",
        "mssql.focused-page-wait-writers",
    ]),
    limit: IncidentLimit::Wait(WaitLimit::WAIT),
    responsible: crate::who::PAGE,
    names: &[],
    over: NO_REQUEST_SURVIVES,
    shown_by: |wait| {
        matches!(wait, SeenWait::For(WaitResourceKind::MemoryPage | WaitResourceKind::PageIo)).then(Extent::default)
    },
    words: SignalWords {
        name: || SignalName::Kind("page"),
        first_question: GeneralQuestion::AboutTheRequestAndOthers,
        in_common: |signal| page(signal).map(named),
        waits_for: |signal| page(signal).cloned().map(Contended::Resource),
        unanswered: Unanswered::FromItsEvidence,
    },
};

/// The poll saw the request. Which task waited for which page comes from the page of tasks.
pub const PAGE_TASK_WAIT: SignalKind<Signal> = SignalKind {
    of: TroubleOf::Database,
    opened_by: &[Opener::Read("mssql.page-wait-tasks", First::Picked("ISNULL(w.wait_duration_ms,0)>=@P3"))],
    asks: Asks::Reads(&["mssql.focused-page-task-holders"]),
    limit: IncidentLimit::Wait(WaitLimit::WAIT),
    responsible: crate::who::PAGE,
    names: &[],
    over: NO_REQUEST_SURVIVES,
    shown_by: |wait| matches!(wait, SeenWait::For(WaitResourceKind::MemoryPage)).then(Extent::default),
    words: SignalWords {
        name: || SignalName::Kind("task-page"),
        first_question: GeneralQuestion::AboutItsEvidence,
        in_common: |signal| page(signal).map(named),
        // It is about one task, and only a follow-up read shows its page.
        waits_for: |_| None,
        unanswered: Unanswered::FromItsEvidence,
    },
};

fn page(signal: &Signal) -> Option<&ObservedWaitResource> {
    match signal {
        Signal::PageWait { resource, .. } => Some(resource),
        Signal::PageTaskWait { task, .. } => Some(&task.resource),
        _ => None,
    }
}

fn named(page: &ObservedWaitResource) -> Cow<'_, str> {
    let awaited = if page.kind == WaitResourceKind::PageIo { "storage" } else { "memory" };
    Cow::Owned(format!("{awaited} page {}", page.native.id))
}
