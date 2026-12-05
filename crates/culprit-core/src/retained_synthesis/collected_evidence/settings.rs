//! One native Settings original feeds the installed pure pipeline without query-history or current catalog claims.
use super::*;
use crate::evidence::NativeProjection;
use crate::{MeasurementScope, Report, locate_error, telemetry::*};
use std::collections::BTreeSet;

pub struct RetainedSettingsAnalysis {
    pub report: Report,
    pub limitations: Vec<CollectedAnalysisLimitation>,
}

#[cfg(any(test, feature = "test-support"))]
pub fn analyze_settings_original(
    original: &dyn OriginalProjection<NativeProjection>,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
) -> Result<RetainedSettingsAnalysis> {
    let fixture_roster = culprit_portable_roster::builtin_roster();
    analyze_settings_original_impl(
        original,
        pipeline,
        RetainedAccess::resolve(&fixture_roster, original.source().target.engine())?,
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
        settings_snapshot_with(original, projection.settings, &header.observed_until, pipeline, engine.roster())?;
    let metadata = original.source().observation.snapshot_settings_context().ok_or_else(|| locate_error!(invalid()))?;
    let owner = engine.owner();
    if !metadata.apply_server_metadata_in(&mut snapshot.server, owner) {
        return Err(locate_error!(invalid()));
    }
    if metadata.format == NativeSettingsFormat::AzureSqlManagedInstanceSettings {
        snapshot.server.set_platform_in(Some(crate::Platform::AzureSqlManagedInstance), owner)?;
    }
    snapshot.observations.extend(projection.native);
    let empty = snapshot.settings.is_empty();
    let outcome = snapshot
        .sources
        .iter_mut()
        .find(|outcome| outcome.source == source_id::SETTINGS)
        .ok_or_else(|| locate_error!(invalid()))?;
    outcome.state = if !projection.complete {
        SourceState::Partial
    } else if empty {
        SourceState::Empty
    } else {
        SourceState::Collected
    };
    outcome.reason = if projection.recovery_limited {
        Some(crate::message!("engine.collected_analysis.recovery_settings").into())
    } else {
        (!projection.complete).then(|| crate::message!("engine.collected_analysis.partial_settings").into())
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
        || !original.original().is_valid()
        || original.records().len() > header.records as usize
    {
        return Err(locate_error!(invalid()));
    }
    Ok(header)
}
/// The proof reader still authenticates each row. This attaches those same native facts, not a new source.
pub fn settings_read(original: &dyn OriginalProjection<NativeProjection>) -> Result<PostgresSettingsRead> {
    validate_original(original)?;
    let source = original.source();
    let observations = observations(original)?;
    let context = source.observation.snapshot_settings_context().ok_or_else(|| locate_error!(invalid()))?;
    if context.format != NativeSettingsFormat::PostgresSettings {
        return Err(locate_error!(invalid()));
    }
    let read = PostgresSettingsRead {
        settings_context: PostgresSettingsContext::new(context.version.clone()),
        observations,
        population_complete: catalogs::complete(original),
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
    settings: Vec<crate::Setting>,
    native: Option<Observation>,
    complete: bool,
    recovery_limited: bool,
}
fn project_settings(original: &dyn OriginalProjection<NativeProjection>) -> Result<SettingsProjection> {
    let context = original.source().observation.snapshot_settings_context().ok_or_else(|| locate_error!(invalid()))?;
    match context.format {
        NativeSettingsFormat::PostgresSettings => {
            let read = settings_read(original)?;
            let advice = read.configuration(original.source().target.database());
            let complete = advice.is_complete();
            let recovery_limited =
                advice.limitations.contains(&PostgresSettingsAdviceLimit::RecoveryMaintenanceInactive);
            // Keep the original PG cohort. ConfigCheck alone applies its same-read recovery policy.
            let settings = read
                .observations
                .iter()
                .filter(|setting| setting.scope == MeasurementScope::Server)
                .filter_map(|setting| read.settings_context.project(setting))
                .collect();
            Ok(SettingsProjection {
                settings,
                native: Some(crate::facts::recorded_settings_read(read)),
                complete,
                recovery_limited,
            })
        }
        NativeSettingsFormat::MysqlGlobalVariables | NativeSettingsFormat::MariaDbGlobalVariables => {
            let observations = observations(original)?;
            let settings: Vec<_> = observations.iter().filter_map(|setting| context.project(setting)).collect();
            let complete =
                catalogs::complete(original) && !observations.is_empty() && settings.len() == observations.len();
            Ok(SettingsProjection { settings, native: None, complete, recovery_limited: false })
        }
        NativeSettingsFormat::MssqlSettings | NativeSettingsFormat::AzureSqlManagedInstanceSettings => {
            let observations = observations(original)?;
            let settings: Vec<_> = observations.iter().filter_map(|setting| context.project(setting)).collect();
            let complete =
                catalogs::complete(original) && !observations.is_empty() && settings.len() == observations.len();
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
