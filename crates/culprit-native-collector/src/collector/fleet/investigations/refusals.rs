//! Follow-ups that a source refused because its login lacks a right, or because it doesn't support them.
//!
//! The same login gets the same answer, and every attempt costs the pool a turn. So the follow-up rests on that
//! connection, and then it is asked again after every other question. Only the process remembers it, and only for that
//! saved connection.

use crate::collector::fleet::{
    admission_state::MAX_FOCUSED_FAMILIES,
    scheduler::{FocusRetry, Outcome},
    work::{Doubt, WorkResult},
};
use culprit_core::telemetry::{CollectionDescription, DiagnosticInvestigationOutcome};
use culprit_model::{ErrorCode, error::SourceRefusal};
use culprit_protocol::{SourceWorkState, collector_fleet::DiagnosticAnalysisIssue};
use std::{collections::BTreeMap, time::Duration};

const HOUR: Duration = Duration::from_secs(60 * 60);

/// A right can be granted and a setting switched on without a restart, and whoever did it because an incident says so
/// waits for the answer. Another release or role comes with a restart or a failover, which ends the rest earlier.
pub(super) fn rest(issue: &DiagnosticAnalysisIssue) -> Duration {
    use DiagnosticAnalysisIssue::Refused;
    match issue {
        _ if issue.lacks_permission() => HOUR,
        Refused { refusal: SourceRefusal::SwitchedOff { .. } } => HOUR,
        _ => HOUR * 24,
    }
}

/// How an attempt without an answer goes into its incident.
pub(super) fn without_answer(issue: DiagnosticAnalysisIssue) -> DiagnosticInvestigationOutcome {
    if issue.may_be_asked_again() {
        DiagnosticInvestigationOutcome::Refused { issue }
    } else {
        DiagnosticInvestigationOutcome::Stopped { issue }
    }
}

/// What the next incidents are told without asking again, if this one was refused for a reason that lasts. A failed
/// login and a busy server give no such reason. Only the server itself can say that a login lacks a right, so a refusal
/// before the read was sent doesn't count for that. A provider that returned something else would do so again, and each
/// time a capture would stay in quarantine.
pub(super) fn lasting(result: &WorkResult) -> Option<DiagnosticAnalysisIssue> {
    if result.doubt == Some(Doubt::OtherAnswer) {
        return Some(DiagnosticAnalysisIssue::EvidenceUnavailable);
    }
    let Outcome::FocusedRetry { reason, source_work, .. } = &result.outcome else { return None };
    let lasts = match result.event.error_code? {
        ErrorCode::PermissionDenied => *source_work == SourceWorkState::Quiescent,
        ErrorCode::Unsupported => {
            matches!(source_work, SourceWorkState::NotStarted | SourceWorkState::Quiescent)
                && !matches!(reason, FocusRetry::Withheld)
        }
        _ => false,
    };
    lasts.then(|| super::execution::event_issue(&result.event)).flatten()
}

/// The start and the role of the server that answered. Another version comes with another start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ServerRun(Option<String>, Option<bool>);

impl ServerRun {
    pub fn of(source: &CollectionDescription) -> Self {
        let context = source.source_read_context().ok();
        let started = context.as_ref().and_then(|context| context.partition.native_epoch()).map(str::to_owned);
        Self(started, context.and_then(|context| context.database_writable))
    }
}

struct Refusal {
    route_revision: String,
    /// What a server doesn't support, another one may. A login lacks its right on both.
    server: Option<ServerRun>,
    issue: DiagnosticAnalysisIssue,
    at: Duration,
    /// Afterwards it only tells that the next refusal is nothing new.
    rests: bool,
}

/// One entry for each follow-up and connection, which is what the scheduler calls a family. It stays until an answer.
#[derive(Default)]
pub(super) struct Refusals(BTreeMap<String, Refusal>);

impl Refusals {
    /// Whether this says something new. A restart that changed nothing doesn't.
    pub fn remember(
        &mut self,
        family: &str,
        route_revision: &str,
        server: ServerRun,
        issue: DiagnosticAnalysisIssue,
        now: Duration,
    ) -> bool {
        if self.0.len() >= MAX_FOCUSED_FAMILIES && !self.0.contains_key(family) {
            // The oldest would be asked again first anyway.
            let oldest = self.0.iter().min_by_key(|(_, refusal)| refusal.at).map(|(family, _)| family.clone());
            if let Some(oldest) = oldest {
                self.0.remove(&oldest);
            }
        }
        let server = (!issue.lacks_permission()).then_some(server);
        let refusal = Refusal { route_revision: route_revision.into(), server, issue, at: now, rests: true };
        let is_known = |known: &Refusal| known.route_revision == route_revision && known.issue == refusal.issue;
        let is_new = !self.0.get(family).is_some_and(is_known);
        self.0.insert(family.into(), refusal);
        is_new
    }

    pub fn end_rests(&mut self, now: Duration) {
        for refusal in self.0.values_mut() {
            refusal.rests &= now.saturating_sub(refusal.at) < rest(&refusal.issue);
        }
    }

    pub fn forget(&mut self, family: &str) {
        self.0.remove(family);
    }

    pub fn has(&self, family: &str, route_revision: &str) -> bool {
        self.0.get(family).is_some_and(|refusal| refusal.route_revision == route_revision)
    }

    /// Another login or server comes with another revision of the saved connection.
    pub fn answer(&self, family: &str, route_revision: &str, server: &ServerRun) -> Option<&DiagnosticAnalysisIssue> {
        let refusal = self.0.get(family).filter(|refusal| refusal.rests && refusal.route_revision == route_revision)?;
        refusal.server.as_ref().is_none_or(|refused| refused == server).then_some(&refusal.issue)
    }
}

#[cfg(test)]
mod tests;
