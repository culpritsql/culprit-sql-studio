//! Host registration and bounded, source-free automatic work. None of these values admits native SQL.

use super::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use std::sync::Arc;

pub use crate::collector::outbox::records::registration::*;
/// The host retains this callback owner after installing it before the first native reservation.
/// A worker never discovers an analyzer, a database connection, or credentials.
pub struct AutomaticSynthesis {
    registration: SynthesisRegistration,
    synthesizer: Arc<dyn Synthesizer>,
    budget: CompletedCaptureBudget,
    roster: Option<Arc<culprit_model::Roster>>,
}
impl AutomaticSynthesis {
    pub fn new(synthesizer: Arc<dyn Synthesizer>, budget: CompletedCaptureBudget) -> Result<Self> {
        Self::with_roster(synthesizer, budget, None)
    }

    pub fn new_in(
        synthesizer: Arc<dyn Synthesizer>,
        budget: CompletedCaptureBudget,
        roster: Arc<culprit_model::Roster>,
    ) -> Result<Self> {
        Self::with_roster(synthesizer, budget, Some(roster))
    }

    fn with_roster(
        synthesizer: Arc<dyn Synthesizer>,
        budget: CompletedCaptureBudget,
        roster: Option<Arc<culprit_model::Roster>>,
    ) -> Result<Self> {
        budget.validate()?;
        let registration =
            SynthesisRegistration::new(synthesizer.analyzer(), synthesizer.rules_version(), roster.as_deref())?;
        Ok(Self { registration, synthesizer, budget, roster })
    }
    pub fn registration(&self) -> &SynthesisRegistration {
        &self.registration
    }
    pub(crate) fn budget(&self) -> CompletedCaptureBudget {
        self.budget
    }
    pub(crate) fn roster(&self) -> Option<&Arc<culprit_model::Roster>> {
        self.roster.as_ref()
    }

    pub(crate) fn analyzer(&self) -> Result<Arc<dyn Synthesizer>> {
        if !self.registration.matches(&self.synthesizer.analyzer(), self.synthesizer.rules_version()) {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        Ok(self.synthesizer.clone())
    }
}

pub use culprit_collector::synthesis_health::*;
