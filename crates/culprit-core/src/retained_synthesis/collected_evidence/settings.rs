//! One native settings original feeds the installed pure pipeline without current catalog claims.
use super::{
    AnalysisOrigin, OriginalProjection, Result, RetainedAccess, Roster, SourceState, finish_retained_report, invalid,
    settings_snapshot_in,
};
use crate::evidence::{NativeProjection, NativeRange};
use crate::{Report, telemetry::*};
use culprit_evidence::original_projection::{analysis::report_limitations, settings::recorded::RecordedSettings};
use culprit_model::{
    catalog::Setting,
    derived_diagnosis::{CollectedAnalysisLimitation, DerivedContextIssue},
    locate_error,
};
use culprit_postgres_knowledge::settings::cohort::{
    PostgresSettingsAcquisition, PostgresSettingsContext, PostgresSettingsRead, RecordedConfigurationCoverage,
};
use culprit_protocol::derived_diagnosis::DerivedFindingScope;

pub struct RetainedSettingsAnalysis {
    pub report: Report,
    pub limitations: Vec<CollectedAnalysisLimitation>,
}

pub fn analyze_settings_original_in(
    original: &dyn OriginalProjection<NativeProjection>,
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
    original: &dyn OriginalProjection<NativeProjection>,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    engine: RetainedAccess<'_>,
) -> Result<RetainedSettingsAnalysis> {
    let captured = RecordedSettings::read::<NativeRange>(original)?;
    SettingsProjection::prepare(captured)?.analyze(pipeline, engine)
}

/// The role limitation and the eventual findings refer to the same qualified native read.
pub(in crate::retained_synthesis) struct SettingsProjection<'a> {
    original: &'a dyn OriginalProjection<NativeProjection>,
    metadata: &'a NativeSettingsContext,
    observed_until: &'a str,
    settings: Vec<Setting>,
    native: Option<Observation>,
    complete: bool,
    recovery_limited: bool,
}

impl<'a> SettingsProjection<'a> {
    pub(in crate::retained_synthesis) fn prepare(captured: RecordedSettings<'a, TelemetryRecord>) -> Result<Self> {
        let original = captured.original();
        let source = original.source();
        let metadata = source.observation.snapshot_settings_context().ok_or_else(|| locate_error!(invalid()))?;
        let mut projection = Self {
            original,
            metadata,
            observed_until: captured.observed_until(),
            settings: Vec::new(),
            native: None,
            complete: false,
            recovery_limited: false,
        };
        match metadata.format {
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
                let recorded = read.recorded_configuration(source.target.database());
                projection.settings = recorded.settings;
                projection.complete = recorded.coverage == RecordedConfigurationCoverage::Complete;
                projection.recovery_limited = recorded.coverage == RecordedConfigurationCoverage::RecoveryLimited;
                projection.native = Some(read.into());
            }
            NativeSettingsFormat::MysqlGlobalVariables
            | NativeSettingsFormat::MariaDbGlobalVariables
            | NativeSettingsFormat::MssqlSettings
            | NativeSettingsFormat::AzureSqlManagedInstanceSettings => {
                projection.settings = captured.rows().filter_map(|row| metadata.project(row)).collect();
                projection.complete = captured.is_complete()
                    && !projection.settings.is_empty()
                    && projection.settings.len() == captured.rows().len();
            }
        }
        Ok(projection)
    }

    pub(in crate::retained_synthesis) fn role_limitation(&self) -> Option<DerivedContextIssue> {
        self.recovery_limited.then_some(DerivedContextIssue::MaintenanceInactiveInRecovery)
    }
    pub(in crate::retained_synthesis) fn original(&self) -> &'a dyn OriginalProjection<NativeProjection> {
        self.original
    }
    pub(in crate::retained_synthesis) fn analyze(
        self,
        pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
        engine: RetainedAccess<'_>,
    ) -> Result<RetainedSettingsAnalysis> {
        let mut limitations = report_limitations(&DerivedFindingScope::Settings, self.complete);
        let mut snapshot =
            settings_snapshot_in(self.original, self.settings, self.observed_until, pipeline, engine.roster())?;
        let owner = engine.owner();
        if !self.metadata.apply_server_metadata_in(&mut snapshot.server, owner) {
            return Err(locate_error!(invalid()));
        }
        if self.metadata.format == NativeSettingsFormat::AzureSqlManagedInstanceSettings {
            snapshot.server.set_platform_in(Some(culprit_model::platform::Platform::AzureSqlManagedInstance), owner)?;
        }
        snapshot.observations.extend(self.native);
        let empty = snapshot.settings.is_empty();
        let outcome = snapshot
            .sources
            .iter_mut()
            .find(|outcome| outcome.source == culprit_model::coverage::sources::SETTINGS)
            .ok_or_else(|| locate_error!(invalid()))?;
        outcome.state = if !self.complete {
            SourceState::Partial
        } else if empty {
            SourceState::Empty
        } else {
            SourceState::Collected
        };
        outcome.reason = if self.recovery_limited {
            Some(culprit_model::message!("engine.collected_analysis.recovery_settings").into())
        } else {
            (!self.complete).then(|| culprit_model::message!("engine.collected_analysis.partial_settings").into())
        };
        let report =
            finish_retained_report(engine.run(pipeline, snapshot)?, AnalysisOrigin::RetainedInput, &mut limitations);
        Ok(RetainedSettingsAnalysis { report, limitations })
    }
}
