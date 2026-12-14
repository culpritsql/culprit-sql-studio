//! One native settings original feeds the installed pure pipeline without current catalog claims.
use super::{AnalysisOrigin, Result, RetainedAccess, Roster, finish_retained_report, invalid, settings_snapshot_in};
use crate::evidence::{NativeProjection, NativeRange};
use crate::{Report, telemetry::*};
use culprit_evidence::original_projection::coverage::RetainedCoverage;
use culprit_evidence::original_projection::{analysis::report_limitations, settings::recorded::RecordedSettings};
use culprit_model::{
    derived_diagnosis::{CollectedAnalysisLimitation, DerivedContextIssue},
    locate_error,
};
use culprit_postgres_knowledge::settings::cohort::{
    PostgresSettingsAcquisition, PostgresSettingsContext, PostgresSettingsRead,
};
use culprit_protocol::derived_diagnosis::DerivedFindingScope;
use culprit_protocol::settings::{RecordedConfiguration, RecordedConfigurationCoverage};

pub struct RetainedSettingsAnalysis {
    pub report: Report,
    pub limitations: Vec<CollectedAnalysisLimitation>,
}

pub fn analyze_settings_original_in(
    original: &NativeProjection<'_>,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    roster: &Roster,
) -> Result<RetainedSettingsAnalysis> {
    analyze_settings_original_impl(
        original,
        pipeline,
        RetainedAccess::resolve(roster, original.source().target.engine())?,
    )
}

pub(super) fn analyze_settings_original_impl(
    original: &NativeProjection<'_>,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    engine: RetainedAccess<'_>,
) -> Result<RetainedSettingsAnalysis> {
    let captured = RecordedSettings::read::<NativeRange>(original)?;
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
        let (recorded, native) = match metadata.format {
            NativeSettingsFormat::PostgresSettings => {
                let read = PostgresSettingsRead {
                    settings_context: PostgresSettingsContext::new(metadata.version.clone()),
                    observations: captured.rows().cloned().collect(),
                    population_complete: captured.is_complete(),
                    acquisition: PostgresSettingsAcquisition::Completed {
                        context: Box::new(captured.acquisition().clone()),
                    },
                };
                if !read.is_valid() {
                    return Err(locate_error!(invalid()));
                }
                (read.recorded_configuration(source.target.database()), Some(read.into()))
            }
            NativeSettingsFormat::MysqlGlobalVariables
            | NativeSettingsFormat::MariaDbGlobalVariables
            | NativeSettingsFormat::MssqlSettings
            | NativeSettingsFormat::AzureSqlManagedInstanceSettings => (captured.project_rows(), None),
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
        if let Some(platform) = self.metadata.format.recorded_platform() {
            snapshot.server.set_platform_in(Some(platform), owner)?;
        }
        snapshot.observations.extend(self.native);
        let empty = snapshot.settings.is_empty();
        RetainedCoverage::record_settings(&mut snapshot.sources, coverage, empty)?;
        let report =
            finish_retained_report(engine.run(pipeline, snapshot)?, AnalysisOrigin::RetainedInput, &mut limitations);
        Ok(RetainedSettingsAnalysis { report, limitations })
    }
}
