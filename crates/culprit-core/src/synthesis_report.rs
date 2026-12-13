//! Concrete report assembly binds the union to its selected snapshot before and after the pipeline.
use culprit_model::{Engine, Result, Roster, error_detail::DeliveryProblem};
use culprit_protocol::ReportParts;

use crate::{Report, ResolvedReport, ResolvedSnapshot, SnapshotDraft as Snapshot};
use culprit_model::identity::DatabaseIdentity;

pub struct RetainedReportParts;

impl ReportParts for RetainedReportParts {
    type Snapshot = Snapshot;
    type Report = Report;
    type Binding = (String, String, DatabaseIdentity);

    fn bind(snapshot: &Snapshot, roster: &Roster, owner: Engine) -> Result<(Engine, Self::Binding)> {
        let admitted = ResolvedSnapshot::open(snapshot, roster, owner)?;
        Ok((admitted.engine(), (snapshot.id.clone(), snapshot.taken_at.clone(), snapshot.database_identity())))
    }

    fn verify(report: &Report, (id, taken_at, database): Self::Binding, roster: &Roster) -> Result<()> {
        if report.snapshot.id != id
            || report.snapshot.taken_at != taken_at
            || report.snapshot.database_identity() != database
        {
            return Err(DeliveryProblem::Integrity.error());
        }
        ResolvedReport::resolve(report, roster)?;
        Ok(())
    }
}
