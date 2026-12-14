//! A SQL Server follow-up must retain its original request, statement and native wait.
use super::MssqlDiagnosticSignal;
use crate::{
    diagnostic_report::MssqlDiagnosticReport, focused_recipe::MssqlFocusedRecipeKind,
    request_work::participant::MssqlRequestFocus,
};
use culprit_protocol::activity::{ActivityLock, ActivityRequestFocus, ActivityWaitFocus, RequestPoint, RequestSession};

impl MssqlDiagnosticSignal {
    /// A primary report and a separately enrolled source read have independent lifecycles.
    pub fn has_primary_question(&self) -> bool {
        self.primary_questions(None).iter().any(Option::is_some)
    }

    /// Once the page is known, prefer investigating its writers before repeating the wait lookup.
    pub fn primary_questions(&self, report: Option<&MssqlDiagnosticReport>) -> [Option<MssqlFocusedRecipeKind>; 2] {
        use MssqlFocusedRecipeKind as Recipe;
        match self {
            Self::PageTaskWait { .. } => [Some(Recipe::PageTaskHolders), None],
            Self::RequestMemory { .. } => [Some(Recipe::RequestMemory), None],
            Self::CompilationAdmission { .. } => [Some(Recipe::CompilationAdmission), None],
            Self::PageWait { .. } if matches!(report, Some(MssqlDiagnosticReport::PageWait { .. })) => {
                [Some(Recipe::PageWaitWriters), Some(Recipe::PageWait)]
            }
            Self::PageWait { .. } => [Some(Recipe::PageWait), None],
            Self::WorkerStarvation { .. } | Self::LogRateGovernance { .. } => [None, None],
        }
    }

    pub fn identifies_page_wait<N, L>(&self, focus: &ActivityWaitFocus<RequestPoint<N, L>>) -> bool {
        let request = focus.participant();
        matches!(self, Self::PageWait { key, statement_identity, resource }
            if request.target.engine() == crate::ID
                && key == &request.original.key
                && statement_identity.as_ref() == Some(&request.statement_identity)
                && resource == &focus.resource)
    }

    pub fn matches_request_memory<N: RequestSession, L: ActivityLock>(
        &self,
        focus: &ActivityRequestFocus<RequestPoint<N, L>>,
    ) -> bool {
        matches!(self, Self::RequestMemory { key, statement_identity }
            if key == &focus.original.key && statement_identity.as_ref() == Some(&focus.statement_identity))
            && focus.is_request_memory_focus()
    }

    pub fn matches_compilation_admission<N: RequestSession, L: ActivityLock>(
        &self,
        focus: &ActivityRequestFocus<RequestPoint<N, L>>,
    ) -> bool {
        matches!(self, Self::CompilationAdmission { key, statement_identity }
            if key == &focus.original.key && statement_identity.as_ref() == Some(&focus.statement_identity))
            && focus.is_compilation_admission_focus()
    }
}
