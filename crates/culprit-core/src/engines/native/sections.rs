//! The native owner declares which report sections it supplies and how to populate its dashboard.

use crate::engines::OperationalDashboard;
use culprit_check_kit::sections::GenericDecl;
use culprit_model::reports::dashboard::TileStatus;

pub trait NativeSections: Send + Sync {
    /// The sections of this owner that are only labels and values.
    fn generic_sections(&self) -> &'static [&'static GenericDecl] {
        &[]
    }

    fn claims_generic_section(&self, id: &str) -> bool {
        self.generic_sections().iter().any(|section| section.id == id)
    }

    fn permits_generic_section(&self, id: &str) -> bool {
        self.claims_generic_section(id) || !<dyn NativeSections>::any_engine_claims_generic_section(id)
    }

    fn operational_dashboard(
        &self,
        input: &OperationalDashboard<'_>,
    ) -> culprit_checks::views::dashboard::health::OperationalTiles {
        input.readings.replica_lag(
            &input.findings,
            None,
            TileStatus::Unavailable,
            culprit_model::key!("view.dashboard.replication.unreadable"),
        )
    }

    fn jobs_declaration(&self) -> Option<&'static culprit_check_kit::sections::JobsDecl> {
        None
    }
}

impl NativeSections for super::Portable {}

impl dyn NativeSections {
    pub(crate) fn any_engine_claims_generic_section(id: &str) -> bool {
        super::registry::builtin().entries().any(|owner| owner.spec.sections().claims_generic_section(id))
    }
}
