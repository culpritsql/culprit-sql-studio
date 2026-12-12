use super::{
    Arc, BuiltinWarehouseProjection, CollectionCancellation, Contract, EvidenceCapture, EvidenceReadBudget,
    EvidenceReader, EvidenceService, ObjectReadTransport, Result, Roster, incidents, invalid,
};
use culprit_protocol::{WarehouseWindowQuery, WindowNativeClock};

impl EvidenceService {
    pub fn from_test_reader(
        roster: Arc<Roster>,
        contract: Contract,
        recovery: Arc<dyn ObjectReadTransport>,
        reader: EvidenceReader,
    ) -> Self {
        Self {
            pipeline: Arc::new(culprit_core::analysis::Pipeline::builtin()),
            projection: Arc::new(BuiltinWarehouseProjection),
            roster,
            contract,
            recovery,
            reader,
        }
    }

    pub fn set_test_roster(&mut self, roster: Arc<Roster>) {
        self.roster = roster;
    }

    pub fn replace_test_recovery(&mut self, recovery: Arc<dyn ObjectReadTransport>) {
        self.recovery = recovery;
    }

    pub fn project_telemetry_for_test(
        captures: &[&EvidenceCapture],
        roster: &Roster,
    ) -> Result<Option<crate::WindowTelemetry>> {
        use incidents::window::telemetry;
        let qualified = telemetry::qualify_operational_windows(captures, &|| Ok(()))?;
        telemetry::project(captures, qualified, roster, &BuiltinWarehouseProjection, &|| Ok(()))
    }

    pub fn project_deadlock_for_test(
        source_name: &str,
        scope: crate::MeasurementScope,
        event: &crate::telemetry::DeadlockEvent,
        owner: culprit_model::Engine,
    ) -> crate::Deadlock {
        crate::deadlock::from_event(source_name, scope, event, owner).expect("a valid retained event fixture")
    }

    pub async fn first_preflight_clock_for_test(
        &self,
        request: &WarehouseWindowQuery,
        budget: EvidenceReadBudget,
        cancellation: &CollectionCancellation,
    ) -> Result<WindowNativeClock> {
        let session = self.session(budget, cancellation)?;
        let selected = super::incidents::window::select(self, request, budget, session).await?;
        selected.published().first().map(|analysis| analysis.native_clock.clone()).ok_or_else(invalid)
    }
}
