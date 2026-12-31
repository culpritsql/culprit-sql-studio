//! Which engine's captures can hold its incidents. Their owners qualify the original source, route, partition and
//! measurement on capture and on replay.
use super::{CollectionDescription, ProviderIncidentSource, own};
#[cfg(engine_owns = "incidents")]
use crate::telemetry::DiagnosticScope;
use crate::telemetry::TelemetryRecord;
use culprit_check_kit::incident_limit::Extent;
use culprit_model::MeasurementScope;
#[cfg(engine_owns = "incidents")]
use culprit_protocol::own_incidents::IncidentFamily;

impl ProviderIncidentSource {
    pub(in crate::telemetry::diagnostics::originals) fn classify(
        source: &CollectionDescription,
    ) -> Option<(Self, MeasurementScope)> {
        let found = own::rules_of(&source.target.engine())?.classify(source)?;
        (source.observation.snapshot()?.is_valid() && source.partition_is_consistent()).then_some(found)
    }

    #[cfg(engine_owns = "incidents")]
    pub(in crate::telemetry::diagnostics::originals) fn fits_scope(self, scope: &DiagnosticScope) -> bool {
        self.measurement(&scope.target, &scope.partition, &scope.source) == Some(scope.measurement_scope)
    }

    /// `None` if each row speaks for itself.
    pub(in crate::telemetry::diagnostics::originals) fn incidents_of_all<'a>(
        self,
        source: &CollectionDescription,
        records: &[&'a TelemetryRecord],
    ) -> Option<own::ByRow<'a>> {
        own::rules_of(&source.target.engine())?.incidents_of_all(self, source, records)
    }
}

/// `None` for a row that says it with its own fact.
pub(in crate::telemetry::diagnostics::originals) fn shared_extent(
    source: &CollectionDescription,
    record: &TelemetryRecord,
) -> Option<Extent> {
    own::rules_of(&source.target.engine())?.extent(source, record)
}
