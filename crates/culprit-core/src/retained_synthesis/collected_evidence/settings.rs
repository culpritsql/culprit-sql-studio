//! One native Settings original feeds the installed pure pipeline without query-history or current catalog claims.

use culprit_evidence::original_projection::state::complete_catalog;
use culprit_postgres_knowledge::settings::cohort::{PostgresSettingsAcquisition, PostgresSettingsContext};
use culprit_protocol::settings::SettingObservation;

use super::{
    AnalysisOrigin, OriginalProjection, Result, RetainedAccess, Roster, SourceState, finish_retained_report, invalid,
    limit, settings_snapshot_in,
};
use crate::evidence::{NativeProjection, NativeRange};
use crate::{Report, telemetry::*};
use culprit_evidence::original_projection::references::verified_range;
use culprit_model::derived_diagnosis::{CollectedAnalysisLimit, CollectedAnalysisLimitation};
use culprit_model::locate_error;
use culprit_model::time::canonical_time;
use culprit_postgres_knowledge::settings::cohort::RecordedConfigurationCoverage;
use culprit_protocol::TelemetryStream;
use std::collections::BTreeSet;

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

pub(crate) fn analyze_settings_original_impl(
    original: &dyn OriginalProjection<NativeProjection>,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    engine: RetainedAccess<'_>,
) -> Result<RetainedSettingsAnalysis> {
    let header = validate_original(original)?;
    let projection = project_settings(original)?;
    let mut limitations = vec![
        limit(None, CollectedAnalysisLimit::MissingCurrentServerMetadata),
        limit(None, CollectedAnalysisLimit::MissingSchema),
        limit(None, CollectedAnalysisLimit::MissingResourceMeasurements),
    ];
    if !projection.complete {
        limitations.push(limit(None, CollectedAnalysisLimit::MissingSettings));
    }
    let mut snapshot =
        settings_snapshot_in(original, projection.settings, &header.observed_until, pipeline, engine.roster())?;
    let metadata = original.source().observation.snapshot_settings_context().ok_or_else(|| locate_error!(invalid()))?;
    let owner = engine.owner();
    if !metadata.apply_server_metadata_in(&mut snapshot.server, owner) {
        return Err(locate_error!(invalid()));
    }
    if metadata.format == NativeSettingsFormat::AzureSqlManagedInstanceSettings {
        snapshot.server.set_platform_in(Some(culprit_model::platform::Platform::AzureSqlManagedInstance), owner)?;
    }
    snapshot.observations.extend(projection.native);
    let empty = snapshot.settings.is_empty();
    let outcome = snapshot
        .sources
        .iter_mut()
        .find(|outcome| outcome.source == culprit_model::coverage::sources::SETTINGS)
        .ok_or_else(|| locate_error!(invalid()))?;
    outcome.state = if !projection.complete {
        SourceState::Partial
    } else if empty {
        SourceState::Empty
    } else {
        SourceState::Collected
    };
    outcome.reason = if projection.recovery_limited {
        Some(culprit_model::message!("engine.collected_analysis.recovery_settings").into())
    } else {
        (!projection.complete).then(|| culprit_model::message!("engine.collected_analysis.partial_settings").into())
    };
    let report =
        finish_retained_report(engine.run(pipeline, snapshot)?, AnalysisOrigin::RetainedInput, &mut limitations);
    Ok(RetainedSettingsAnalysis { report, limitations })
}

fn validate_original(original: &dyn OriginalProjection<NativeProjection>) -> Result<&StateSnapshotDescription> {
    let source = original.source();
    let header = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    let execution = source.observation.snapshot_acquisition_context().ok_or_else(|| locate_error!(invalid()))?;
    if header.dataset != SnapshotDataset::Settings
        || !source.partition_is_consistent()
        || !header.is_valid()
        || !execution.has_qualified_local_owner()
        || execution.database_writable.is_none()
        || execution.target != source.target
        || canonical_time(&header.observed_from)? != canonical_time(&execution.observed_from)?
        || canonical_time(&header.observed_until)? != canonical_time(&execution.observed_until)?
        || !source
            .observation
            .snapshot_settings_context()
            .is_some_and(|context| context.is_valid_for(source.target.engine()))
        || original.records().len() > header.records as usize
    {
        return Err(locate_error!(invalid()));
    }
    verified_range::<NativeRange>(original)?;
    Ok(header)
}
/// The proof reader still authenticates each row. This attaches those same native facts, not a new source.
pub fn settings_read(original: &dyn OriginalProjection<NativeProjection>) -> Result<PostgresSettingsRead> {
    validate_original(original)?;
    postgres_read(original)
}

fn postgres_read(original: &dyn OriginalProjection<NativeProjection>) -> Result<PostgresSettingsRead> {
    let source = original.source();
    let observations = observations(original)?;
    let context = source.observation.snapshot_settings_context().ok_or_else(|| locate_error!(invalid()))?;
    if context.format != NativeSettingsFormat::PostgresSettings {
        return Err(locate_error!(invalid()));
    }
    let read = PostgresSettingsRead {
        settings_context: PostgresSettingsContext::new(context.version.clone()),
        observations,
        population_complete: complete_catalog(original),
        acquisition: PostgresSettingsAcquisition::Completed {
            context: Box::new(
                source.observation.snapshot_acquisition_context().ok_or_else(|| locate_error!(invalid()))?.clone(),
            ),
        },
    };
    if !read.is_valid() {
        return Err(locate_error!(invalid()));
    }
    Ok(read)
}

struct SettingsProjection {
    settings: Vec<culprit_model::catalog::Setting>,
    native: Option<Observation>,
    complete: bool,
    recovery_limited: bool,
}
fn project_settings(original: &dyn OriginalProjection<NativeProjection>) -> Result<SettingsProjection> {
    let context = original.source().observation.snapshot_settings_context().ok_or_else(|| locate_error!(invalid()))?;
    match context.format {
        NativeSettingsFormat::PostgresSettings => {
            let read = postgres_read(original)?;
            let recorded = read.recorded_configuration(original.source().target.database());
            Ok(SettingsProjection {
                settings: recorded.settings,
                native: Some(read.into()),
                complete: recorded.coverage == RecordedConfigurationCoverage::Complete,
                recovery_limited: recorded.coverage == RecordedConfigurationCoverage::RecoveryLimited,
            })
        }
        NativeSettingsFormat::MysqlGlobalVariables | NativeSettingsFormat::MariaDbGlobalVariables => {
            let observations = observations(original)?;
            let settings: Vec<_> = observations.iter().filter_map(|setting| context.project(setting)).collect();
            let complete =
                complete_catalog(original) && !observations.is_empty() && settings.len() == observations.len();
            Ok(SettingsProjection { settings, native: None, complete, recovery_limited: false })
        }
        NativeSettingsFormat::MssqlSettings | NativeSettingsFormat::AzureSqlManagedInstanceSettings => {
            let observations = observations(original)?;
            let settings: Vec<_> = observations.iter().filter_map(|setting| context.project(setting)).collect();
            let complete =
                complete_catalog(original) && !observations.is_empty() && settings.len() == observations.len();
            Ok(SettingsProjection { settings, native: None, complete, recovery_limited: false })
        }
    }
}
fn observations(original: &dyn OriginalProjection<NativeProjection>) -> Result<Vec<SettingObservation>> {
    let source = original.source();
    let mut keys = BTreeSet::new();
    let mut observations = Vec::new();
    for row in original.records() {
        let TelemetryRecord::Setting(native) = &row.row().record else { return Err(locate_error!(invalid())) };
        if !native.is_valid()
            || !keys.insert((&native.namespace, &native.name))
            || !source.observation.accepts_snapshot_record(TelemetryStream::SettingObservations, &native.source)
        {
            return Err(locate_error!(invalid()));
        }
        observations.push(native.clone());
    }
    Ok(observations)
}
