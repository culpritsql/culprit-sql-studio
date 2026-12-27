//! One native settings original feeds the installed pure pipeline without current catalog claims.
use super::{AnalysisOrigin, Result, RetainedAccess, finish_retained_report, invalid, settings_snapshot_in};
use crate::evidence::NativeProjection;
use crate::{Report, telemetry::*};
use culprit_check_kit::{
    Contributions,
    own_settings::{OwnSettings, SavedSettings},
};
use culprit_evidence::original_projection::coverage::RetainedCoverage;
use culprit_evidence::original_projection::{analysis::report_limitations, settings::recorded::RecordedSettings};
use culprit_model::{
    coverage::sources,
    derived_diagnosis::{CollectedAnalysisLimitation, DerivedContextIssue},
    error_detail::DeliveryProblem,
    locate_error,
};
use culprit_protocol::derived_diagnosis::DerivedFindingScope;
use culprit_protocol::settings::{RecordedConfiguration, RecordedConfigurationCoverage};

pub struct RetainedSettingsAnalysis {
    pub report: Report,
    pub limitations: Vec<CollectedAnalysisLimitation>,
}

#[cfg(any(test, feature = "test-support"))]
pub fn analyze_settings_original_in(
    original: &NativeProjection<'_>,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    roster: &super::Roster,
) -> Result<RetainedSettingsAnalysis> {
    let engine = RetainedAccess::resolve(roster, original.source().target.engine())?;
    let captured = RecordedSettings::read::<crate::evidence::NativeRange>(original)?;
    SettingsProjection::prepare(captured)?.analyze(pipeline, engine)
}

/// The role limitation and the eventual findings refer to the same qualified native read.
pub(in crate::retained_synthesis) struct SettingsProjection<'a> {
    original: &'a NativeProjection<'a>,
    metadata: &'a NativeSettingsContext,
    observed_until: &'a str,
    recorded: RecordedConfiguration,
    native: Option<Observation>,
}

impl<'a> SettingsProjection<'a> {
    pub(in crate::retained_synthesis) fn prepare(captured: RecordedSettings<'a, TelemetryRecord>) -> Result<Self> {
        let original = captured.original();
        let source = original.source();
        let metadata = source.observation.snapshot_settings_context().ok_or_else(|| locate_error!(invalid()))?;
        let (recorded, native) = match crate::engines::settings::keeps_settings(&metadata.format.engine()) {
            None => (captured.project_rows(), None),
            Some(keep) => {
                let read = SavedSettings {
                    version: &metadata.version,
                    rows: captured.rows().collect(),
                    complete: captured.is_complete(),
                    acquisition: captured.acquisition(),
                    database: source.target.database(),
                };
                let (recorded, fact) = keep(read).ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
                (recorded, Some(Observation::database(sources::SETTINGS, ObservationBody::Engine(fact))))
            }
        };
        Ok(Self { original, metadata, observed_until: captured.observed_until(), recorded, native })
    }

    pub(in crate::retained_synthesis) fn role_limitation(&self) -> Option<DerivedContextIssue> {
        (self.recorded.coverage == RecordedConfigurationCoverage::RecoveryLimited)
            .then_some(DerivedContextIssue::MaintenanceInactiveInRecovery)
    }
    pub(in crate::retained_synthesis) fn original(&self) -> &'a NativeProjection<'a> {
        self.original
    }
    pub(in crate::retained_synthesis) fn analyze(
        self,
        pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
        engine: RetainedAccess<'_>,
    ) -> Result<RetainedSettingsAnalysis> {
        let coverage = self.recorded.coverage;
        let mut limitations =
            report_limitations(&DerivedFindingScope::Settings, coverage == RecordedConfigurationCoverage::Complete);
        let mut snapshot = settings_snapshot_in(
            self.original,
            self.recorded.settings,
            self.observed_until,
            pipeline,
            engine.roster(),
        )?;
        let owner = engine.owner();
        if !self.metadata.apply_server_metadata_in(&mut snapshot.server, owner) {
            return Err(locate_error!(invalid()));
        }
        if let Some(platform) = self.metadata.format.platform() {
            snapshot.server.set_platform_in(Some(platform), owner)?;
        }
        snapshot.observations.extend(self.native);
        let empty = snapshot.settings.is_empty();
        RetainedCoverage::record_settings(&mut snapshot.sources, coverage, empty)?;
        let captured = Some(super::described(self.original.source(), []));
        let contributions = Contributions { captured, ..Contributions::default() };
        let report = engine.run_with_contributions(pipeline, snapshot, &contributions)?;
        let report = finish_retained_report(report, AnalysisOrigin::RetainedInput, &mut limitations);
        Ok(RetainedSettingsAnalysis { report, limitations })
    }
}
