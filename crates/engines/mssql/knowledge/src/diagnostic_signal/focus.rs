//! A SQL Server follow-up must retain its original request, its native wait and the statement it recorded, if any.
use super::MssqlDiagnosticSignal;
use crate::{
    diagnostic_report::MssqlDiagnosticReport,
    focused_recipe::{MssqlFocusedRecipeKind, diagnostic::MssqlDiagnosticFocus},
    request_work::participant::MssqlRequestFocus,
};
use culprit_check_kit::incident_limit::Trouble;
use culprit_model::ActivityScopeBasis;
use culprit_protocol::{
    activity::{ActivityLock, ActivityRequestFocus, ActivityWaitFocus, RequestPoint, RequestSession},
    collector_fleet::MissingIdentity,
    diagnostic_revision::FocusPlan,
    own_focus::OwnAnswer,
};

/// A task waits for a page only for moments, while the work of the whole request goes on. So the tasks come before the
/// general question about a long-running request, and that one follows in any case.
pub const BEFORE_CURRENT_WORK: MssqlFocusedRecipeKind = MssqlFocusedRecipeKind::PageWaitTasks;

type QuestionAboutRequest<Row> = fn(Box<ActivityRequestFocus<Row>>) -> MssqlDiagnosticFocus<Row>;

impl MssqlDiagnosticSignal {
    /// Once the page is known, prefer investigating its writers before repeating the wait lookup.
    pub fn primary_questions(&self, report: Option<&MssqlDiagnosticReport>) -> [Option<MssqlFocusedRecipeKind>; 2] {
        use MssqlFocusedRecipeKind as Recipe;
        match self {
            Self::PageTaskWait { .. } => [Some(Recipe::PageTaskHolders), None],
            Self::RequestMemory { .. } => [Some(Recipe::RequestMemory), None],
            Self::CompilationAdmission { .. } => [Some(Recipe::CompilationAdmission), None],
            Self::PageWait { .. } if report.is_some_and(|report| report.leads_on_from().is_some()) => {
                [Some(Recipe::PageWaitWriters), Some(Recipe::PageWait)]
            }
            Self::PageWait { .. } => [Some(Recipe::PageWait), None],
            Self::WorkerStarvation { .. } | Self::LogRateGovernance { .. } => [None, None],
        }
    }

    /// The engine's own question about a request of a poll, before anybody else is named in it. `None` if the trigger asks
    /// no such question.
    pub fn question_about_request<Row>(&self) -> Option<QuestionAboutRequest<Row>> {
        use MssqlDiagnosticFocus as Question;
        match self {
            Self::RequestMemory { .. } => Some(|focus| Question::RequestMemory { focus, others: None }),
            Self::CompilationAdmission { .. } => Some(|focus| Question::CompilationAdmission { focus, waiters: None }),
            _ => None,
        }
    }

    /// Anybody who waits for the page can be asked about it.
    pub fn identifies_page_wait<N, L>(&self, focus: &ActivityWaitFocus<RequestPoint<N, L>>) -> bool {
        focus.participant().target.engine() == crate::ID
            && matches!(self, Self::PageWait { resource, .. } if *resource == focus.resource)
    }

    /// Anybody who waits for memory can be asked about it, also when the request that opened the incident has ended.
    pub fn matches_request_memory<N: RequestSession, L: ActivityLock>(
        &self,
        focus: &ActivityRequestFocus<RequestPoint<N, L>>,
    ) -> bool {
        matches!(self, Self::RequestMemory { .. }) && self.is_shared_by(focus) && focus.is_request_memory_focus()
    }

    pub fn matches_compilation_admission<N: RequestSession, L: ActivityLock>(
        &self,
        focus: &ActivityRequestFocus<RequestPoint<N, L>>,
    ) -> bool {
        matches!(self, Self::CompilationAdmission { .. })
            && self.is_shared_by(focus)
            && focus.is_compilation_admission_focus()
    }

    fn is_shared_by<N, L>(&self, focus: &ActivityRequestFocus<RequestPoint<N, L>>) -> bool {
        self.contended().is_some_and(|contended| focus.original.waits_for(&contended))
    }

    pub fn plan_page_wait<N, L>(
        &self,
        native_epoch_present: bool,
        participant: Result<ActivityRequestFocus<RequestPoint<N, L>>, MissingIdentity>,
        original: &RequestPoint<N, L>,
    ) -> FocusPlan<ActivityWaitFocus<RequestPoint<N, L>>> {
        let Self::PageWait { resource, .. } = self else {
            return FocusPlan::NotRequired;
        };
        let participant = match participant {
            Ok(participant) => participant,
            Err(part) => return part.into(),
        };
        if !native_epoch_present {
            return MissingIdentity::Epoch.into();
        }
        if original.scope != ActivityScopeBasis::RequestDatabase {
            return MissingIdentity::Database.into();
        }
        if original.wait.as_ref().and_then(|wait| wait.native_type.as_ref()).is_none() {
            return MissingIdentity::Wait.into();
        }
        FocusPlan::Ready(Box::new(ActivityWaitFocus { participant, resource: resource.clone() }))
    }
}
