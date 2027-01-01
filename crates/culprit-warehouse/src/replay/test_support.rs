use super::{
    Arc, ArchiveDomain, CancellationToken, Contract, EvidenceCapture, EvidenceReadBudget, EvidenceReader,
    EvidenceService, ObjectReadTransport, Result, Roster, invalid,
};
use culprit_evidence::reader_contract::archive::PublishedAnswers;
use culprit_protocol::{WarehouseWindowQuery, WindowNativeClock};

impl<D: ArchiveDomain> EvidenceService<D> {
    pub fn from_test_reader(
        roster: Arc<Roster>,
        contract: Contract,
        recovery: Arc<dyn ObjectReadTransport>,
        reader: EvidenceReader,
    ) -> Self {
        Self { pipeline: Arc::new(D::pipeline()), roster, contract, recovery, reader }
    }

    pub fn set_test_roster(&mut self, roster: Arc<Roster>) {
        self.roster = roster;
    }

    pub fn replace_test_recovery(&mut self, recovery: Arc<dyn ObjectReadTransport>) {
        self.recovery = recovery;
    }

    pub fn project_telemetry_for_test(
        captures: &[&EvidenceCapture<D>],
        roster: &Roster,
    ) -> Result<Option<D::Telemetry>> {
        let qualified = D::qualify(captures, &|| Ok(()))?;
        D::telemetry(captures, qualified, roster, &mut Vec::new(), &|| Ok(()))
    }

    pub async fn first_preflight_clock_for_test(
        &self,
        request: &WarehouseWindowQuery,
        budget: EvidenceReadBudget,
        cancellation: &CancellationToken,
    ) -> Result<WindowNativeClock> {
        let session = self.session(budget, cancellation)?;
        let selected = super::incidents::window::select(self, request, Default::default(), budget, session).await?;
        selected.published().first().map(|analysis| analysis.native_clock().clone()).ok_or_else(invalid)
    }
}
