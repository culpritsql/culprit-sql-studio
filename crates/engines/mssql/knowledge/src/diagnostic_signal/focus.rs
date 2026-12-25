//! A SQL Server follow-up must retain its original request, its native wait and the statement it recorded, if any.
use super::MssqlDiagnosticSignal;
use crate::{
    diagnostic_report::MssqlDiagnosticReport, focused_recipe::MssqlFocusedRecipeKind,
    request_work::participant::MssqlRequestFocus,
};
use culprit_model::ActivityScopeBasis;
use culprit_protocol::{
    activity::{ActivityLock, ActivityRequestFocus, ActivityWaitFocus, RequestPoint, RequestSession},
    collector_fleet::MissingIdentity,
    diagnostic_revision::FocusPlan,
};

/// A task waits for a page only for moments, while the work of the whole request goes on. So the tasks come before the
/// general question about a long-running request, and that one follows in any case.
pub const BEFORE_CURRENT_WORK: MssqlFocusedRecipeKind = MssqlFocusedRecipeKind::PageWaitTasks;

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
                && *statement_identity == request.statement_identity
                && resource == &focus.resource)
    }

    pub fn matches_request_memory<N: RequestSession, L: ActivityLock>(
        &self,
        focus: &ActivityRequestFocus<RequestPoint<N, L>>,
    ) -> bool {
        matches!(self, Self::RequestMemory { key, statement_identity }
            if key == &focus.original.key && *statement_identity == focus.statement_identity)
            && focus.is_request_memory_focus()
    }

    pub fn matches_compilation_admission<N: RequestSession, L: ActivityLock>(
        &self,
        focus: &ActivityRequestFocus<RequestPoint<N, L>>,
    ) -> bool {
        matches!(self, Self::CompilationAdmission { key, statement_identity }
            if key == &focus.original.key && *statement_identity == focus.statement_identity)
            && focus.is_compilation_admission_focus()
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
