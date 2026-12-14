//! The same recorded analysis, target and route must authorize publication and borrowed replay.
use super::{CollectionSource, SourceObservation};
use crate::{
    IncidentDatabaseSelector,
    derived_diagnosis::{CachedStatementEvidence, DerivedChange, DerivedFinding, DerivedIncident, RecordedFinding},
    invalid_page,
};
use culprit_model::{Result, locate_error, reports::jobs::NativeJobIdentity};
use serde::Serialize;

impl<Dataset, Settings, Profile, Request, Blocking, Scope, Fact>
    SourceObservation<Dataset, Settings, Profile, Request, Blocking, Scope, Fact>
{
    pub fn require_incident<Session: Serialize, Cached: CachedStatementEvidence>(
        source: &impl CollectionSource<Observation = Self>,
        row: &DerivedIncident<Session, Cached>,
    ) -> Result<()> {
        let Self::DerivedDiagnosis(header) = source.observation() else {
            return Err(locate_error!(invalid_page(), "telemetry.export.derived_incident_source_is_derived_diagnosis"));
        };
        let (target, _) = source.target_partition();
        if !row.fits_description(header) {
            return Err(locate_error!(invalid_page(), "telemetry.export.derived_incident_matches_description"));
        }
        if row.entry.target_id != target.telemetry_id()? {
            return Err(locate_error!(invalid_page(), "telemetry.export.derived_incident_target_id_matches"));
        }
        if row.entry.target_scope != target.measurement_scope() {
            return Err(locate_error!(invalid_page(), "telemetry.export.derived_incident_target_scope_matches"));
        }
        if !IncidentDatabaseSelector::matches_target(&row.database, target) {
            return Err(locate_error!(invalid_page(), "telemetry.export.derived_incident_database_matches"));
        }
        Ok(())
    }

    pub fn require_finding<F: RecordedFinding>(
        source: &impl CollectionSource<Observation = Self>,
        row: &DerivedFinding<F>,
    ) -> Result<()> {
        let Self::DerivedDiagnosis(header) = source.observation() else {
            return Err(locate_error!(invalid_page(), "telemetry.export.derived_finding_source_is_derived_diagnosis"));
        };
        let (target, _) = source.target_partition();
        row.require_advice_owner(&target.engine())?;
        if !row.fits_description(header) {
            return Err(locate_error!(invalid_page(), "telemetry.export.derived_finding_matches_description"));
        }
        if !IncidentDatabaseSelector::matches_target(&row.database, target) {
            return Err(locate_error!(invalid_page(), "telemetry.export.derived_finding_database_matches"));
        }
        Ok(())
    }

    pub fn require_change<Identity: NativeJobIdentity>(
        source: &impl CollectionSource<Observation = Self>,
        row: &DerivedChange<Identity>,
    ) -> Result<()> {
        let Self::DerivedDiagnosis(header) = source.observation() else {
            return Err(locate_error!(invalid_page(), "telemetry.export.derived_change_source_is_derived_diagnosis"));
        };
        if !row.fits_description(header) {
            return Err(locate_error!(invalid_page(), "telemetry.export.derived_change_matches_description"));
        }
        let (target, _) = source.target_partition();
        if !IncidentDatabaseSelector::matches_target(&row.database, target) {
            return Err(locate_error!(invalid_page(), "telemetry.export.derived_change_database_matches"));
        }
        Ok(())
    }
}
