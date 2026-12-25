//! The components of a Hyperscale database, as one answer to what limited its log writes.
use crate::telemetry::source_read::{answer::response::SourceReadResponse, invalid};
use culprit_model::error::Result;
use culprit_mssql::{
    resources::hyperscale_log_components::HyperscaleLogComponent, source_read::log_rate::LogRateAnswer,
};
use culprit_protocol::DiagnosticEvidenceRef;

impl<'a> SourceReadResponse<'a> {
    pub(super) fn log_rate(self) -> Result<LogRateAnswer> {
        let components = self.log_components().collect::<Vec<_>>();
        LogRateAnswer::from_components(self.receipts, components)
    }

    pub(super) fn log_components(
        &self,
    ) -> impl Iterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a HyperscaleLogComponent)>> + '_ {
        self.points().map(|row| {
            let (reference, point) = row?;
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::HyperscaleLogComponent(component),
            )) = &point.body
            else {
                return Err(culprit_model::locate_error!(invalid()));
            };
            Ok((reference, component.as_ref()))
        })
    }
}
